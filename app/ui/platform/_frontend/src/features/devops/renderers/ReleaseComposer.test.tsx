import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { activationIssue, connect, templateName, type Graph, type InventoryPolicy } from "../domain/releaseGraph";
import { preparePlan, planStatusAt, validPlan } from "../domain/releasePlan";
import { installedRoutes } from "../repositories/delivery";
import { releaseFlow, releasePermissions, releaseReview } from "../repositories/releaseFlow";
import { releaseTemplates } from "../repositories/releaseTemplates";
import DevOpsWorkspace from "./DevOpsWorkspace";
import { canvasLayout, template } from "./ReleaseCanvas";
import ReleaseComposer, { ProjectReview } from "./ReleaseComposer";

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
const batch = { ...approval, expiresAt: "2099-01-01T00:00:00Z", actors: [{ id: "requester", username: "alex" }],
  candidates: armed.candidates.map((c) => ({ ...c, applicationId: "shop-" + c.pipelineId, deploymentId: "prod", generation: 4 })) };
const task = { projectId: project.id, version: batch.version, mode: "ENFORCED", status: "READY", flow: batch };
const review = (closed = false) => <LocaleProvider><ProjectReview project={project} routes={installedRoutes}
  credential="subject" onBack={() => {}} salesClosed={closed} onExpired={expire} /></LocaleProvider>;
const reviewStatus = (status: string) => waitFor(() =>
  expect(document.querySelector("[data-review-status]")?.getAttribute("data-review-status")).toBe(status));
const preview = {
  projectId: project.id, version: 3, mode: "PREVIEW", pipelineCount: 2, currentAction: "devops.pipeline.activate",
  currentGranted: false, permissions: ["edit", "activate", "start", "review", "execute", "cancel", "reset", "rollback"]
    .map((key) => ({ action: "devops.release." + key, granted: key === "review" }))
};
const previewState = (state: string) => waitFor(() =>
  expect(document.querySelector("[data-release-permissions]")?.getAttribute("data-release-permissions")).toBe(state));
const view = (closed = false, subjectId?: string, plannedRelease?: string) => <LocaleProvider><ReleaseComposer plannedRelease={plannedRelease} tenant="store" subjectId={subjectId} project={project} pipelines={pipelines}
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

it.each(["builder", "operator", "requester", "another"])("keeps both review decisions independent of the author, activator and starter for %s", async actor => {
  const f = service(batch);
  render(view(false, actor));
  await stage("WAITING_APPROVAL");
  for (const key of ["APPROVE", "REJECT"]) {
    expect(action(key).disabled).toBe(actor !== "another");
    if (actor !== "another") fireEvent.click(action(key));
  }
  expect(document.querySelector("input[name=release-reason]")).toBeNull();
  expect(action("CANCEL").disabled).toBe(false);
  expect(f).toHaveBeenCalledTimes(1);
});

it("does not substitute a replacement approval for the batch linked from my work", async () => {
  const read = service(task);
  render(<LocaleProvider><ProjectReview project={project} routes={installedRoutes} credential="subject"
    onBack={() => {}} salesClosed={false} onExpired={expire}
    expected={{ projectId: project.id, version: batch.version, digest: "sha256:" + "9".repeat(64), expiresAt: batch.expiresAt }} /></LocaleProvider>);
  await reviewStatus("changed");
  expect(document.querySelector("[data-action=APPROVE],[data-action=REJECT]")).toBeNull();
  expect(read).toHaveBeenCalledTimes(1);
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "loads only my selected project's batch via $devops, opens the same workflow and restores focus on return", async (routes) => {
    const page = (items: unknown[]) => ({ scope: { tenantId: "tenant" }, items });
    const f = service(page([{ id: "other", name: "Other" }, project]), page([]), page(pipelines), task, batch,
      { ...task, mode: "PREVIEW" }, task);
    const app = (token: string) => <LocaleProvider><DevOpsWorkspace tenant="tenant" credential={token} routes={routes}
      git zot hosting canProvision salesClosed={false} version="1" /></LocaleProvider>;
    const { rerender } = render(app("session"));
    await screen.findByRole("option", { name: /Shop/ });
    choose("project", "shop");
    expect(f).toHaveBeenCalledTimes(3);
    fireEvent.click(action("project-review"));
    await reviewStatus("READY");
    expect(f.mock.calls[3]?.[0]).toBe(routes.devops + "projects/shop/release-review");
    expect(f.mock.calls[3]?.[1]).toMatchObject({ method: "GET", cache: "no-store", headers: { Authorization: "Bearer session" } });
    expect(f.mock.calls[3]?.[1].body).toBeUndefined();
    expect(screen.getByText("alex")).toBeTruthy();
    const candidate = document.querySelector("[data-pipeline-id=tax]")!;
    expect(candidate.textContent).toContain("shop-tax / prod");
    expect(candidate.textContent).toContain(digest);
    expect(action("RELEASE")).toBeNull();
    fireEvent.click(action("review-compose"));
    await stage("WAITING_APPROVAL");
    expect(f.mock.calls[4]?.[0]).toBe(routes.devops + "projects/shop/release-flow");
    expect(action("APPROVE").disabled).toBe(false);
    fireEvent.click(action("back"));
    await reviewStatus("READY");
    expect(document.querySelector("[data-review-mode=PREVIEW]")).toBeTruthy();
    fireEvent.click(action("back"));
    expect(document.activeElement).toBe(action("project-review"));
    fireEvent.click(action("project-review"));
    await reviewStatus("READY");
    fireEvent.click(action("REJECT"));
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(f).toHaveBeenCalledTimes(7);
    rerender(app("other"));
    expect(document.querySelector("[data-review-status], dialog[open]")).toBeNull();
    expect(screen.queryByText("team/tax")).toBeNull();
  });

it.each(["NONE", "SELF", "DENIED", "CLOSED", "EXPIRED", "BLOCKED"])("exposes no batch or decision when %s", async (status) => {
  const f = service({ projectId: "shop", version: status === "NONE" ? 0 : 3, status, mode: "PREVIEW" }, task);
  render(review());
  await reviewStatus(status);
  expect(action("APPROVE")).toBeNull();
  expect(action("REJECT")).toBeNull();
  expect(document.querySelector("[data-pipeline-id]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(action("refresh-review"));
  await reviewStatus("READY");
  expect(f).toHaveBeenCalledTimes(2);
});

it.each([["APPROVE", "APPROVED"], ["REJECT", "REJECTED"]])("confirms %s with the frozen digest and a real reason", async (actionName, result) => {
  const f = service(task, { ...batch, version: 4, state: result, approvedBy: actionName === "APPROVE" ? "reviewer" : undefined });
  render(review());
  await reviewStatus("READY");
  fireEvent.click(action(actionName));
  const prompt = screen.getByRole("dialog");
  expect(prompt.textContent).toContain("shop-tax / prod");
  expect(prompt.textContent).toContain(digest);
  choose("release-reason", "   ");
  expect(prompt.querySelector("button[data-confirm]:disabled")).toBeTruthy();
  fireEvent(prompt, new Event("cancel", { cancelable: true }));
  expect(document.querySelector("dialog[open]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);
  confirm(actionName, "  verified artifacts  ");
  await reviewStatus(result);
  expect(f).toHaveBeenCalledTimes(2);
  const [path, init] = f.mock.calls[1]!;
  expect(path).toBe(installedRoutes.devops + "projects/shop/release-flow");
  expect(init.method).toBe("POST");
  expect(init.headers["Idempotency-Key"]).toMatch(/^console-[a-f0-9]{32}$/);
  expect(JSON.parse(init.body)).toEqual({ action: actionName, expectedVersion: 3, digest, reason: "verified artifacts" });
  expect(action("APPROVE")).toBeNull();
  expect(action("RELEASE")).toBeNull();
});

it.each([401, 403, 404, 503])("drops a previously visible task and its evidence on refresh failure %i", async (code) => {
  service(task, code);
  render(review());
  await reviewStatus("READY");
  fireEvent.click(action("refresh-review"));
  expect(screen.queryByText("alex")).toBeNull();
  await reviewStatus(code === 503 ? "unavailable" : "accessLost");
  expect(document.querySelector("[data-pipeline-id]")).toBeNull();
  expect(screen.queryByText("private backend detail")).toBeNull();
  expect(action("APPROVE")).toBeNull();
  expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
});

it("reconciles a conflict once without carrying a decision over to the next batch", async () => {
  const next = { ...task, version: 7, flow: { ...batch, version: 7, digest: "sha256:" + "c".repeat(64) } };
  const f = service(task, 409, next, next, 403);
  render(review());
  await reviewStatus("READY");
  confirm("APPROVE", "First batch");
  await reviewStatus("changed");
  expect(f.mock.calls.map(([, init]) => init.method)).toEqual(["GET", "POST", "GET"]);
  expect(action("APPROVE")).toBeNull();
  expect(screen.queryByText("alex")).toBeNull();
  fireEvent.click(action("refresh-review"));
  await reviewStatus("READY");
  confirm("REJECT", "Second batch");
  await reviewStatus("accessLost");
  expect(JSON.parse(f.mock.calls[4]?.[1].body)).toMatchObject({ expectedVersion: 7, digest: next.flow.digest });
  expect(screen.queryByText("alex")).toBeNull();
});

it("does not infer my approval from a lost response or a different receipt", async () => {
  const f = service(task, 503, { version: 4, projectId: "shop", mode: "ENFORCED", status: "NONE" }, task,
    { ...batch, version: 4, state: "APPROVED", approvedBy: "reviewer", digest: "sha256:" + "c".repeat(64) });
  render(review());
  await reviewStatus("READY");
  confirm("APPROVE", "Verify");
  await reviewStatus("unknown");
  fireEvent.click(action("refresh-review"));
  await reviewStatus("NONE");
  fireEvent.click(action("refresh-review"));
  await reviewStatus("READY");
  confirm("APPROVE", "Verify");
  await reviewStatus("unknown");
  expect(f).toHaveBeenCalledTimes(5);
});

it("rejects replay responses for a later version, another decision or a missing approval record", async () => {
  const approved = { ...batch, state: "APPROVED", approvedBy: "reviewer", version: 4 };
  const f = service({ ...approved, version: 6 }, { ...approved, state: "REJECTED", approvedBy: undefined },
    { ...approved, approvedBy: undefined }, { ...approved, state: "REJECTED" });
  const submit = (action: "APPROVE" | "REJECT") => releaseFlow(installedRoutes, "shop", "subject",
    new AbortController().signal, { action, digest, reason: "Checked", expectedVersion: 3 });
  for (const action of ["APPROVE", "APPROVE", "APPROVE", "REJECT"] as const) {
    await expect(submit(action)).rejects.toThrow("INVALID_RELEASE_FLOW");
  }
  expect(f).toHaveBeenCalledTimes(4);
});

it("expires an open decision at the server deadline without polling or sending", async () => {
  vi.useFakeTimers();
  try {
    const f = service({ ...task, flow: { ...batch, expiresAt: new Date(Date.now() + 3000).toISOString() } });
    await act(async () => { render(review()); });
    fireEvent.click(action("APPROVE"));
    choose("release-reason", "Reviewed");
    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(document.querySelector("[data-review-status=EXPIRED]")).toBeTruthy();
    expect(document.querySelector("dialog[open], [data-pipeline-id], [data-confirm]")).toBeNull();
    expect(action("REJECT")).toBeNull();
    expect(f).toHaveBeenCalledTimes(1);
  } finally { vi.useRealTimers(); }
});

it("checks the deadline again at submission even when the timer did not fire", async () => {
  const f = service(task);
  render(review());
  await reviewStatus("READY");
  fireEvent.click(action("REJECT"));
  choose("release-reason", "Check again");
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(batch.expiresAt));
  try { fireEvent.click(document.querySelector("[data-confirm=REJECT]")!); }
  finally { clock.mockRestore(); }
  await reviewStatus("EXPIRED");
  expect(f).toHaveBeenCalledTimes(1);
});

it("allows read-only review refresh when sales close", async () => {
  const f = service(task, task);
  render(review(true));
  await reviewStatus("CLOSED");
  fireEvent.click(action("refresh-review"));
  await reviewStatus("CLOSED");
  expect(action("APPROVE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it.each([{ version: 4 }, { digest: "sha256:" + "d".repeat(64) }, { expiresAt: "2099-01-02T00:00:00Z" }])(
  "never follows a review link into a different batch %o", async (change) => {
    const f = service({ ...batch, ...change });
    render(<LocaleProvider><ReleaseComposer tenant="store" reviewLink={batch} project={project} pipelines={pipelines}
      routes={installedRoutes} credential="subject" onBack={() => {}} salesClosed={false} onExpired={expire} /></LocaleProvider>);
    await screen.findByText(/返回「我的审批」|Return to My reviews/);
    expect(action("APPROVE")).toBeNull();
    expect(screen.queryByText("team/tax")).toBeNull();
    expect(f).toHaveBeenCalledTimes(1);
  });

it("validates project, version, mode, candidates and participants before showing a review", async () => {
  const bad = [{ ...task, mode: "GRANTED" }, { ...task, projectId: "foreign" }, { ...task, version: 4 },
    { ...task, status: "SELF" }, { ...task, extra: 1 }, { ...task, flow: undefined },
    ...[{ state: "APPROVED" }, { projectId: "foreign" }, { expiresAt: "2099" }, { approvedBy: "alex" },
      { author: undefined }, { activatedBy: undefined }, { startedBy: undefined }, { digest: undefined },
      ...[{ applicationId: undefined }, { deploymentId: undefined }, { generation: 0 }, { phase: "DEPLOYED" },
        { runId: undefined }, { manifestDigest: undefined }, { attempt: undefined }, { mergeCommit: undefined }]
        .map((patch) => ({ candidates: batch.candidates.map((c) => ({ ...c, ...patch })) }))]
      .map((patch) => ({ ...task, flow: { ...batch, ...patch } }))];
  const f = service(...bad);
  const get = (id = "shop") => releaseReview(installedRoutes, id, "subject", new AbortController().signal);
  await expect(get("../other")).rejects.toThrow();
  for (let i = 0; i < bad.length; i++) await expect(get()).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(bad.length);
});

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

it("shows only actionable workflow guidance and rechecks joint release access on refresh", async () => {
  const page = (items: unknown[]) => ({ scope: { tenantId: "tenant" }, items });
  let allowed = false;
  const api = vi.fn(async (url: string) => {
    if (url.endsWith("/projects")) return Response.json(page([project]));
    if (url.endsWith("/source-connections")) return Response.json(page([]));
    if (url.endsWith("/pipelines")) return allowed ? Response.json(page(pipelines)) : Response.json({}, { status: 403 });
    if (url.endsWith("/projects/shop/workflow-models")) return Response.json({ ...page([]), projectId: project.id });
    return Response.json({}, { status: 500 });
  });
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="reader" routes={installedRoutes}
    git zot hosting canProvision salesClosed={false} version="1" /></LocaleProvider>);
  await screen.findByRole("option", { name: /Shop/ });
  choose("project", "shop");
  fireEvent.click(action("compose"));
  await screen.findByText("暂无可见流程");
  expect(screen.queryByText(/新建一个空白流程/)).toBeNull();
  expect(action("new-model")).toBeNull();
  expect(action("joint-release")).toBeNull();
  allowed = true;
  fireEvent.click(action("refresh-models"));
  await waitFor(() => expect(action("joint-release")).toBeTruthy());
  expect(action("new-model")).toBeNull();
  allowed = false;
  await waitFor(() => expect(action("refresh-models").disabled).toBe(false));
  fireEvent.click(action("refresh-models"));
  await waitFor(() => expect(action("joint-release")).toBeNull());
  await screen.findByText("暂无可见流程");
  expect(api.mock.calls.some(([url]) => url.endsWith("/release-flow"))).toBe(false);
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "reads only the chosen project on demand via $devops and clears it on identity change", async (routes) => {
    const page = (items: unknown[]) => ({ scope: { tenantId: "tenant" }, items });
    const f = service(page([{ id: "other", name: "Other" }, project]), page([]), page(pipelines),
      { ...page([]), projectId: project.id }, approval, preview, 403);
    const app = (token: string) => <LocaleProvider><DevOpsWorkspace tenant="tenant" credential={token}
      routes={routes} git zot hosting canProvision salesClosed={false} version="1" /></LocaleProvider>;
    const { rerender } = render(app("session"));
    await screen.findByRole("option", { name: /Shop/ });
    expect(f).toHaveBeenCalledTimes(3);
    choose("project", "shop");
    fireEvent.click(action("compose"));
    await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
    expect(document.querySelector("[data-action=new-model]")).toBeNull();
    expect(f.mock.calls[3]?.[0]).toBe(routes.devops + "projects/shop/workflow-models");
    fireEvent.click(action("joint-release"));
    await stage("WAITING_APPROVAL");
    expect(f.mock.calls[4]?.[0]).toBe(routes.devops + "projects/shop/release-flow");
    expect(f.mock.calls[4]?.[1].headers).toEqual(expect.objectContaining({ Authorization: "Bearer session" }));
    expect(document.querySelector("[data-workflow]")?.textContent).toContain("team/tax");
    expect(document.querySelector("details[data-pipeline-id=tax]")?.textContent).toContain("team/tax");
    fireEvent.click(action("preview-permissions"));
    await previewState("ready");
    rerender(app("other"));
    expect(screen.queryByText("team/tax")).toBeNull();
    expect(document.querySelector("[data-release-permissions]")).toBeNull();
    await waitFor(() => expect(f).toHaveBeenCalledTimes(7));
  });

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "reads my grants only on demand via $devops without deciding the batch commands", async (routes) => {
    const f = service(approval, preview, { ...preview, permissions: preview.permissions.map((entry) => ({ ...entry, granted: false })) });
    render(<LocaleProvider><ReleaseComposer tenant="store" project={project} pipelines={pipelines} routes={routes}
      credential="subject" onBack={() => {}} salesClosed={false} onExpired={expire} /></LocaleProvider>);
    await stage("WAITING_APPROVAL");
    expect(f).toHaveBeenCalledTimes(1);
    const trigger = action("preview-permissions");
    trigger.focus();
    fireEvent.click(trigger);
    await previewState("ready");
    const dialog = screen.getByRole("dialog", { name: "权限预览" });
    expect(f.mock.calls[1]?.[0]).toBe(routes.devops + "projects/shop/release-permissions");
    expect(f.mock.calls[1]?.[1]).toMatchObject({ method: "GET", cache: "no-store", headers: { Authorization: "Bearer subject" } });
    expect(f.mock.calls[1]?.[1].body).toBeUndefined();
    expect(dialog.querySelector('[data-current-action="devops.pipeline.activate"]')?.textContent).toContain("2 条流水线");
    expect(dialog.querySelectorAll("[data-permission]")).toHaveLength(8);
    expect(dialog.querySelectorAll("[data-permission][data-granted=true]")).toHaveLength(1);
    expect(dialog.querySelector('[data-permission="devops.release.review"]')?.textContent).toContain("已授权");
    expect(dialog.textContent).toContain("职责分离");
    expect(dialog.textContent).not.toContain("可上线");
    expect(action("CANCEL").disabled).toBe(false);
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(document.activeElement).toBe(trigger);
    expect(document.querySelector("[data-permission]")).toBeNull();
    fireEvent.click(trigger);
    await previewState("ready");
    expect(document.querySelectorAll("[data-permission][data-granted=false]")).toHaveLength(8);
    fireEvent.click(screen.getByLabelText("关闭权限预览"));
    expect(action("APPROVE").disabled).toBe(false);
    expect(f).toHaveBeenCalledTimes(3);
  });

it("checks the saved empty flow even with unsaved pipelines and keeps the reload confirmation", async () => {
  const f = service(empty, { ...preview, currentAction: "devops.project.create", pipelineCount: 0, version: 0 }, 409, draft,
    { ...preview, version: draft.version });
  render(view());
  await stage("EMPTY");
  fireEvent.click(document.querySelector("[data-template=conditional]")!);
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
  expect(document.querySelector('[data-current-action="devops.project.create"]')?.textContent).toContain("创建项目");
  expect(action("SAVE").disabled).toBe(false);
  fireEvent.click(action("refresh-permissions"));
  await previewState("changed");
  expect(document.querySelector("[data-permission]")).toBeNull();
  fireEvent.click(action("reload-flow"));
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(document.querySelector("[data-confirm=reload]")!);
  await stage("DRAFT");
  expect(f.mock.calls[3]?.[0]).toBe(installedRoutes.devops + "projects/shop/release-flow");
  await previewState("ready");
  expect(f.mock.calls[4]?.[0]).toBe(installedRoutes.devops + "projects/shop/release-permissions");
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("never turns failed reads or a new saved version into a grant or denial", async () => {
  service(approval, preview, 503, { ...preview, version: 4 });
  render(view(true));
  await stage("WAITING_APPROVAL");
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
  expect(action("APPROVE").disabled).toBe(true);
  fireEvent.click(action("refresh-permissions"));
  await previewState("unavailable");
  expect(document.querySelector("[data-granted]")).toBeNull();
  expect(screen.queryByText("private backend detail")).toBeNull();
  fireEvent.click(action("refresh-permissions"));
  await previewState("changed");
  expect(document.querySelector("[data-granted]")).toBeNull();
  fireEvent.click(screen.getByLabelText("关闭权限预览"));
  expect(action("CANCEL").disabled).toBe(false);
});

it.each([401, 403])("clears the batch and all grants on a %i preview response", async (status) => {
  service(approval, preview, status);
  render(view());
  await stage("WAITING_APPROVAL");
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
  fireEvent.click(action("refresh-permissions"));
  await waitFor(() => expect(screen.queryByText("team/tax")).toBeNull());
  expect(document.querySelector("[data-release-permissions]")).toBeNull();
  expect(action("preview-permissions")).toBeNull();
  expect(action("APPROVE")).toBeNull();
  expect(expire).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
});

it("cancels a closed preview and ignores stale failures after reopening", async () => {
  const f = service(approval);
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; })).mockResolvedValueOnce(Response.json(preview));
  render(view());
  await stage("WAITING_APPROVAL");
  fireEvent.click(action("preview-permissions"));
  await previewState("loading");
  expect(document.querySelector("[data-granted]")).toBeNull();
  fireEvent.click(screen.getByLabelText("关闭权限预览"));
  expect(f.mock.calls[1]?.[1].signal.aborted).toBe(true);
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
  await act(async () => finish(Response.json({}, { status: 401 })));
  expect(expire).not.toHaveBeenCalled();
  expect(document.querySelectorAll("[data-permission]")).toHaveLength(8);
});

it("counts each bound pipeline only once in a saved draft even with incomplete checks", async () => {
  const duplicate = template([pipelines[0]!, pipelines[0]!], false);
  service({ ...draft, graph: { ...duplicate, nodes: [...duplicate.nodes, { kind: "VERIFY", id: "free", x: 12, y: 400 }] } },
    { ...preview, version: draft.version, pipelineCount: 1, currentGranted: true });
  render(view());
  await stage("DRAFT");
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
  expect(document.querySelector("[data-current-action]")?.textContent).toContain("1 条流水线");
  expect(action("ACTIVATE").disabled).toBe(true);
});

it("rejects a different project, unexpected mode, inconsistent counts and malformed grants", async () => {
  const first = preview.permissions[0]!;
  const rest = preview.permissions.slice(1);
  const invalid = [{ projectId: "other" }, { mode: "UNKNOWN" }, { currentGranted: "true" }, { version: -1 },
    { pipelineCount: 1 }, { currentAction: "devops.project.create" }, { permissions: rest }, { unknown: true },
    { permissions: preview.permissions.slice().reverse() }, { permissions: [rest[0], ...rest] },
    { permissions: [{ ...first, granted: "false" }, ...rest] }, { permissions: [{ ...first, extra: true }, ...rest] }];
  service({ ...approval, graph: template(pipelines, true) }, ...invalid.map((props) => ({ ...preview, ...props })));
  const signal = new AbortController().signal;
  const saved = await releaseFlow(installedRoutes, "shop", "subject", signal);
  for (let i = 0; i < invalid.length; i++) {
    await expect(releasePermissions(installedRoutes, saved, "subject", signal)).rejects.toThrow("INVALID_RELEASE_FLOW");
  }
});

const eligible = {
  ...preview, version: draft.version, currentGranted: true,
  permissions: preview.permissions.map(({ action }) => ({ action, granted: action === "devops.release.activate" }))
};
const applied = { projectId: project.id, version: draft.version, mode: "ENFORCED" };
const enforced = { ...eligible, ...applied, currentGranted: false };
const mode = () => document.querySelector("[data-release-permissions]")?.getAttribute("data-permission-mode");
const submitEnforcement = () => document.querySelector<HTMLButtonElement>("[data-confirm=enforce-permissions]")!;
async function openPermissions() {
  fireEvent.click(action("preview-permissions"));
  await previewState("ready");
}
function enforce() {
  fireEvent.click(action("enforce-permissions"));
  choose("confirm-project-id", project.id);
  fireEvent.click(submitEnforcement());
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "requires a fresh exact project ID, commits once and reads back actual grants via $devops", async (routes) => {
    const f = service(draft, eligible, applied, enforced);
    render(<LocaleProvider><ReleaseComposer tenant="store" project={project} pipelines={pipelines} routes={routes}
      credential="subject" onBack={() => {}} salesClosed={false} onExpired={expire} /></LocaleProvider>);
    await stage("DRAFT");
    expect(f).toHaveBeenCalledTimes(1);
    await openPermissions();
    expect(mode()).toBe("PREVIEW");
    fireEvent.click(action("enforce-permissions"));
    const input = document.querySelector<HTMLInputElement>("[name=confirm-project-id]")!;
    expect(document.activeElement).toBe(input);
    expect(screen.getByRole("dialog").textContent).toContain("无法切回");
    for (const value of ["", "Shop", " shop", "shop ", "other"]) {
      choose("confirm-project-id", value);
      expect(submitEnforcement().disabled).toBe(true);
    }
    choose("confirm-project-id", "shop");
    expect(submitEnforcement().disabled).toBe(false);
    fireEvent.keyDown(input, { key: "Escape" });
    expect(document.activeElement).toBe(action("enforce-permissions"));
    expect(f).toHaveBeenCalledTimes(2);
    fireEvent.click(action("enforce-permissions"));
    expect(submitEnforcement().disabled).toBe(true);
    choose("confirm-project-id", "shop");
    fireEvent.click(submitEnforcement());
    await previewState("ready");
    expect(mode()).toBe("ENFORCED");
    expect(action("enforce-permissions")).toBeNull();
    expect(document.querySelector("[name=confirm-project-id]")).toBeNull();
    expect(screen.getByRole("dialog").textContent).toContain("仅供对照");
    expect(screen.getByRole("dialog").textContent).toContain("不能替代审批权");
    expect(document.querySelector('[data-current-action][data-granted=false]')).toBeTruthy();
    expect(document.querySelectorAll("[data-permission]")).toHaveLength(8);
    expect(document.querySelector('[data-permission="devops.release.review"][data-granted=false]')).toBeTruthy();
    const url = routes.devops + "projects/shop/release-permissions";
    expect(f.mock.calls.slice(1).map(([path, init]) => [path, init.method])).toEqual([[url, "GET"], [url, "POST"], [url, "GET"]]);
    const write = f.mock.calls[2]![1];
    expect(write.headers).toMatchObject({ Authorization: "Bearer subject", "Content-Type": "application/json",
      "Idempotency-Key": expect.stringMatching(/^console-[a-f0-9]{32}$/) });
    expect(JSON.parse(write.body)).toEqual({ action: "ENFORCE", expectedVersion: 1, confirmProjectId: project.id });
    expect(action("ACTIVATE").disabled).toBe(false);
  });

it("uses project creation as the old check for an empty flow and never saves the suggested template", async () => {
  const before = { ...eligible, version: 0, pipelineCount: 0, currentAction: "devops.project.create" };
  const f = service(empty, before, { ...applied, version: 0 }, { ...before, mode: "ENFORCED" });
  render(view());
  await stage("EMPTY");
  await openPermissions();
  enforce();
  await previewState("ready");
  expect(mode()).toBe("ENFORCED");
  expect(JSON.parse(f.mock.calls[2]![1].body).expectedVersion).toBe(0);
  expect(f.mock.calls.filter(([path]) => path.endsWith("release-flow"))).toHaveLength(1);
  expect(action("SAVE").disabled).toBe(false);
});

it.each([
  { reason: "legacy grant missing", access: { ...eligible, currentGranted: false } },
  { reason: "activation missing", access: { ...eligible, permissions: preview.permissions } },
  { reason: "already enforced", access: { ...eligible, mode: "ENFORCED" } },
  { reason: "flow armed", access: { ...eligible, version: armed.version } },
  { reason: "sales closed", access: eligible },
  { reason: "dirty draft", access: eligible }
])("keeps enforcement unavailable for $reason without changing command access", async ({ reason, access }) => {
  const saved = reason === "flow armed" ? armed : draft;
  const f = service(saved, access);
  render(view(reason === "sales closed"));
  await stage(saved.state);
  if (reason === "dirty draft") addVerification();
  const command = saved === armed ? "START" : "ACTIVATE";
  const disabled = action(command).disabled;
  await openPermissions();
  expect(action("enforce-permissions")).toBeNull();
  expect(action(command).disabled).toBe(disabled);
  expect(document.querySelectorAll("[data-permission]")).toHaveLength(8);
  expect(f).toHaveBeenCalledTimes(2);
});

it("reloads a conflicting flow before grants and never replays the write on a changed graph", async () => {
  const f = service(draft, eligible, 409, armed, { ...eligible, version: armed.version });
  render(view());
  await stage("DRAFT");
  await openPermissions();
  enforce();
  await previewState("changed");
  expect(document.querySelector("[data-granted]")).toBeNull();
  expect(action("enforce-permissions")).toBeNull();
  fireEvent.click(action("reload-flow"));
  await stage("ARMED");
  await previewState("ready");
  expect(action("enforce-permissions")).toBeNull();
  expect(f.mock.calls.slice(3).map(([url, init]) => [url.split("/").pop(), init.method]))
    .toEqual([["release-flow", "GET"], ["release-permissions", "GET"]]);
});

it("keeps the acknowledged mode but no earlier grants while rechecking, then clears the project on denial", async () => {
  const f = service(draft, eligible, applied);
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
  render(view());
  await stage("DRAFT");
  await openPermissions();
  enforce();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  await previewState("loading");
  expect(mode()).toBe("ENFORCED");
  expect(document.querySelector("[data-granted]")).toBeNull();
  expect(action("enforce-permissions")).toBeNull();
  await act(async () => finish(Response.json({}, { status: 403 })));
  expect(action("preview-permissions")).toBeNull();
  expect(document.querySelector("[data-release-permissions]")).toBeNull();
  expect(document.querySelector("[data-permission-mode]")).toBeNull();
});

it("retains only the acknowledged mode when the readback fails or still says preview", async () => {
  const f = service(draft, eligible, applied, 503, eligible, enforced);
  render(view());
  await stage("DRAFT");
  await openPermissions();
  enforce();
  await previewState("applied");
  for (let i = 0; i < 2; i++) {
    expect(mode()).toBe("ENFORCED");
    expect(document.querySelector("[data-granted]")).toBeNull();
    expect(action("enforce-permissions")).toBeNull();
    expect(screen.queryByText("private backend detail")).toBeNull();
    fireEvent.click(action("refresh-permissions"));
    await previewState(i ? "ready" : "applied");
  }
  expect(mode()).toBe("ENFORCED");
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each([401, 403])("clears access to the flow and permissions on %i at enforcement", async (status) => {
  const f = service(draft, eligible, status);
  render(view());
  await stage("DRAFT");
  await openPermissions();
  enforce();
  await waitFor(() => expect(action("preview-permissions")).toBeNull());
  expect(action("ACTIVATE")).toBeNull();
  expect(document.querySelector("[data-permission]")).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(expire).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
  expect(f).toHaveBeenCalledTimes(3);
});

it("re-queries and requires a fresh confirmation with the same key after an uncertain result", async () => {
  const f = service(draft, eligible);
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }))
    .mockResolvedValueOnce(Response.json(eligible)).mockResolvedValueOnce(Response.json(applied)).mockResolvedValueOnce(Response.json(enforced));
  render(view());
  await stage("DRAFT");
  await openPermissions();
  vi.useFakeTimers();
  try {
    enforce();
    expect(submitEnforcement().disabled).toBe(true);
    fireEvent.click(submitEnforcement());
    fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
    expect(screen.getByRole("dialog")).toBeTruthy();
    await act(async () => { await vi.advanceTimersByTimeAsync(31000); });
  } finally { vi.useRealTimers(); }
  await previewState("unknown");
  expect(mode()).toBeNull();
  expect(action("enforce-permissions")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  expect(f.mock.calls[2]![1].signal.aborted).toBe(true);
  fireEvent.click(screen.getByLabelText("关闭权限预览"));
  await openPermissions();
  expect(submitEnforcement()).toBeNull();
  enforce();
  await previewState("ready");
  expect(mode()).toBe("ENFORCED");
  const writes = f.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(2);
  expect(writes[0]![1].headers["Idempotency-Key"]).toEqual(writes[1]![1].headers["Idempotency-Key"]);
  await act(async () => finish(Response.json({}, { status: 401 })));
  expect(expire).not.toHaveBeenCalled();
  expect(mode()).toBe("ENFORCED");
});

it.each([{ mode: "PREVIEW" }, { version: 2 }, { projectId: "other" }, { extra: true }])(
  "never acknowledges an invalid enforcement response %j", async (invalid) => {
    const f = service(draft, eligible, { ...applied, ...invalid });
    render(view());
    await stage("DRAFT");
    await openPermissions();
    enforce();
    await previewState("unknown");
    expect(mode()).toBeNull();
    expect(document.querySelector("[data-granted]")).toBeNull();
    expect(f).toHaveBeenCalledTimes(3);
  });

function addVerification() {
  const button = document.querySelector<HTMLButtonElement>("[data-add=VERIFY]")!;
  if (button.closest("[hidden]")) fireEvent.click(screen.getByRole("button", { name: /添加节点|Add node/ }));
  fireEvent.click(button);
}

it.each([true, false])("separates unpositioned API nodes without rewriting the batch or saved layouts (branch %s)", branch => {
  const flow = template(pipelines, branch);
  const input = { ...flow, nodes: flow.nodes.map(n => ({ ...n, x: 0, y: 0 })) };
  const view = canvasLayout(input);
  expect(input.nodes.every(n => n.x === 0 && n.y === 0)).toBe(true);
  expect(view.nodes.map(n => n.id)).toEqual(input.nodes.map(n => n.id));
  expect(view.edges).toEqual(input.edges);
  for (const node of view.nodes) {
    for (const peer of view.nodes) {
      if (node !== peer) expect(Math.abs(node.x - peer.x) > 184 || Math.abs(node.y - peer.y) > 88).toBe(true);
    }
    for (const edge of view.edges.filter(e => e.from === node.id)) {
      expect(view.nodes.find(n => n.id === edge.to)!.x).toBeGreaterThan(node.x);
    }
  }
  const placed = { ...flow, nodes: flow.nodes.map((n, i) => i === 0 ? { ...n, x: 0, y: 0 } : n) };
  expect(canvasLayout(placed)).toEqual(placed);
});

it("lets compact cards reconnect a check without bypassing review or changing saved positions", async () => {
  const f = service(draft, { ...draft, version: 2 });
  render(view());
  await stage("DRAFT");
  const port = document.querySelector("button[data-port=verify1]")!;
  fireEvent.click(port);
  expect(document.querySelector("[data-node-id=retry]")?.getAttribute("data-eligible")).toBe("true");
  const release = document.querySelector("button[data-node-id=release]")!;
  expect(release.getAttribute("data-eligible")).toBe("false");
  fireEvent.click(release);
  expect(action("SAVE").disabled).toBe(true);
  fireEvent.click(port);
  fireEvent.click(document.querySelector("button[data-node-id=review]")!);
  expect(document.querySelector("[data-from=verify1][data-to=review]")).toBeTruthy();
  choose("selected-node", "verify1");
  choose("next-node", "retry");
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  const saved = JSON.parse(f.mock.calls[1]?.[1].body).graph;
  expect(saved.nodes).toEqual(graph.nodes);
  expect(saved.edges).toHaveLength(graph.edges.length);
  expect(saved.edges).toEqual(expect.arrayContaining(graph.edges));
});

it("edits a conditional graph without a mouse and keeps disconnected drafts unarmed", async () => {
  const f = service(empty, draft);
  render(view());
  await stage("EMPTY");
  fireEvent.click(document.querySelector("[data-template=conditional]")!);
  choose("selected-node", "retry");
  choose("node-condition", "ALL_FIRST_PASS");
  addVerification();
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
  expect(command.graph.nodes).toContainEqual(expect.objectContaining({ id: "verify3", pipelineId: "warehouse", x: 24, y: 297 }));
  expect(command.graph.edges.some((edge: { from: string }) => edge.from === "verify3")).toBe(false);
  fireEvent.click(action("remove-node"));
  expect(action("ACTIVATE").disabled).toBe(true);
  expect(document.querySelector("[data-from=verify1]")).toBeNull();
});

const plannedGraph = { ...graph, planRequired: true as const };
const scheduled = { ...armed, graph: plannedGraph };
const epoch = Math.floor(Date.now() / 60000) * 60000;
const hour = 3600000;
const at = (n: number) => new Date(epoch + n * hour).toISOString().replace(".000Z", "Z");
const release = "checkout/1.2 + 税";
const schedule = {
  scope: { tenantId: "store" }, projectId: project.id,
  items: ["shipping", "tax"].map((id, i) => ({ id, title: "Review " + id, release, version: i + 3,
    state: "REVIEWED" as const, plannedAt: at(1 + i), updatedAt: at(-1) }))
};
const plan = { release, opensAt: at(1), closesAt: at(3), requirements: schedule.items.map(({ id, version }) => ({ id, version })) };
const plannedBatch = { ...batch, graph: plannedGraph, plan, planStatus: "UPCOMING" as const, expiresAt: plan.closesAt };
const startPlan = () => {
  fireEvent.click(action("START"));
  choose("plan-release", release);
  choose("plan-opens-at", at(1).slice(0, 16));
  choose("plan-closes-at", at(3).slice(0, 16));
};
const planCheck = (state: string) => waitFor(() =>
  expect(document.querySelector("[data-plan-check]")?.getAttribute("data-plan-check")).toBe(state));

it("keeps the release gate across template and node edits and omits it when cleared", async () => {
  const f = service(empty, { ...draft, graph: plannedGraph }, draft);
  render(view());
  await stage("EMPTY");
  const toggle = () => fireEvent.click(document.querySelector("[name=plan-required]")!);
  toggle();
  fireEvent.click(document.querySelector("[data-template=conditional]")!);
  fireEvent.click(document.querySelector("[data-confirm=conditional]")!);
  addVerification();
  fireEvent.click(action("remove-node"));
  fireEvent.click(action("SAVE"));
  await stage("DRAFT");
  expect(JSON.parse(f.mock.calls[1]?.[1].body).graph.planRequired).toBe(true);
  toggle();
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(3));
  expect(JSON.parse(f.mock.calls[2]?.[1].body).graph).not.toHaveProperty("planRequired");
});

it("locks every revision returned by one exact query, allows early approval and withholds release until rechecked", async () => {
  const approved = { ...plannedBatch, state: "APPROVED", approvedBy: "anna", version: 4 };
  const f = service(scheduled, schedule, plannedBatch, approved, { ...approved, state: "BLOCKED", planStatus: "CHANGED" });
  render(view());
  await stage("ARMED");
  expect(document.querySelector("[name=plan-required]")).toBeNull();
  startPlan();
  expect(f).toHaveBeenCalledTimes(1);
  const start = document.querySelector<HTMLButtonElement>("[data-confirm=START]")!;
  expect(start.disabled).toBe(true);
  fireEvent.click(action("load-plan"));
  await planCheck("ready");
  expect(f.mock.calls[1]?.[0]).toBe(installedRoutes.devops + "projects/shop/requirements?" + new URLSearchParams({ release }));
  expect(document.querySelectorAll("[data-plan-requirement]")).toHaveLength(2);
  expect(document.querySelector("[data-plan-requirement] input")).toBeNull();
  fireEvent.click(start);
  await stage("WAITING_APPROVAL");
  expect(JSON.parse(f.mock.calls[2]?.[1].body)).toEqual({ expectedVersion: 2, action: "START", plan,
    inputs: armed.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId })) });
  expect(document.querySelector("[data-plan-status=UPCOMING]")).toBeTruthy();
  confirm("APPROVE", "Approved");
  await stage("APPROVED");
  expect(action("RELEASE").disabled).toBe(true);
  expect(JSON.parse(f.mock.calls[3]?.[1].body)).toEqual({ action: "APPROVE", expectedVersion: 3, digest, reason: "Approved" });
  fireEvent.click(action("refresh"));
  await stage("BLOCKED");
  expect(action("RELEASE")).toBeNull();
  expect(action("CANCEL")).toBeNull();
  expect(action("RESET").disabled).toBe(false);
  expect(f).toHaveBeenCalledTimes(5);
});

it("blocks partial or unreviewed schedules and clears ready evidence after version edits or lost access", async () => {
  const f = service(scheduled, { ...schedule, nextAfter: "tax." + "c".repeat(64) },
    { ...schedule, items: [{ ...schedule.items[0], state: "DEFERRED" }] }, schedule, 403);
  render(view());
  await stage("ARMED");
  startPlan();
  const check = () => fireEvent.click(action("load-plan"));
  const start = document.querySelector<HTMLButtonElement>("[data-confirm=START]")!;
  check();
  await planCheck("tooMany");
  expect(start.disabled).toBe(true);
  check();
  await planCheck("unreviewed");
  expect(start.disabled).toBe(true);
  check();
  await planCheck("ready");
  const end = document.querySelector<HTMLInputElement>('[name="plan-closes-at"]')!;
  choose("plan-closes-at", at(1).slice(0, 16));
  await planCheck("duration");
  expect(end.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(end.getAttribute("aria-describedby")!)?.getAttribute("role")).toBe("alert");
  expect(start.disabled).toBe(true);
  choose("plan-closes-at", at(2).slice(0, 16));
  await planCheck("outside");
  expect(end.hasAttribute("aria-invalid")).toBe(false);
  expect(end.hasAttribute("aria-describedby")).toBe(false);
  expect(start.disabled).toBe(true);
  choose("plan-closes-at", at(3).slice(0, 16));
  expect(start.disabled).toBe(false);
  choose("plan-release", "other");
  expect(start.disabled).toBe(true);
  expect(document.querySelector("[data-plan-requirement]")).toBeNull();
  check();
  await screen.findByText(/无法访问此项目/);
  expect(start.disabled).toBe(true);
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("presents the frozen plan on the review task and accepts an early decision without re-querying the directory", async () => {
  const f = service({ ...task, flow: plannedBatch },
    { ...plannedBatch, state: "APPROVED", approvedBy: "anna", version: 4 });
  render(review());
  await reviewStatus("READY");
  expect(document.querySelector("[data-plan-status=UPCOMING]")?.textContent).toContain(release);
  confirm("APPROVE", "reviewed early");
  await reviewStatus("APPROVED");
  expect(f).toHaveBeenCalledTimes(2);
});

it("rechecks a window at the final click and never advances an upcoming server decision using local time", async () => {
  const current = { ...plannedBatch, state: "APPROVED", approvedBy: "anna", version: 4, planStatus: "OPEN",
    plan: { ...plan, opensAt: at(-1) } };
  const f = service(current);
  render(view());
  await stage("APPROVED");
  fireEvent.click(action("RELEASE"));
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(plan.closesAt));
  try {
    fireEvent.click(document.querySelector("[data-confirm=RELEASE]")!);
    expect(f).toHaveBeenCalledTimes(1);
  } finally { clock.mockRestore(); }
  expect(planStatusAt(plannedBatch, epoch + 2 * hour)).toBe("UPCOMING");
  expect(planStatusAt({ ...plannedBatch, planStatus: "OPEN" }, epoch + hour)).toBe("OPEN");
  expect(planStatusAt({ ...plannedBatch, planStatus: "OPEN" }, epoch + 3 * hour)).toBe("EXPIRED");
});

it("enforces inclusive open and exclusive close, whole seconds and the two 24-hour bounds", () => {
  const prepare = (start: number, end: number, now = epoch) =>
    preparePlan(release, at(start).slice(0, -1), at(end).slice(0, -1), schedule, now);
  expect(prepare(1, 3)).toEqual(plan);
  expect(prepare(1, 2)).toBe("outside");
  expect(prepare(1, 25)).toMatchObject({ opensAt: at(1) });
  expect(prepare(1, 26)).toBe("duration");
  expect(prepare(1, 3, epoch - 23 * hour)).toEqual(plan);
  expect(prepare(1, 3, epoch - 23 * hour - 1)).toBe("tooEarly");
  expect(prepare(1, 3, epoch + 3 * hour)).toBe("closed");
  expect(prepare(1, 3, epoch + 2 * hour)).toEqual(plan);
  expect(validPlan({ ...plan, closesAt: plan.closesAt.replace("Z", ".1Z") })).toBe(false);
  expect(validPlan({ ...plan, requirements: [...plan.requirements].reverse() })).toBe(false);
  expect(validPlan({ ...plan, requirements: [] })).toBe(false);
});

it("rejects a missing, unrelated or malformed plan and unknown flow modes", async () => {
  const bad = [{ planStatus: undefined }, { plan: undefined }, { graph }, { graph: { ...graph, planRequired: false } },
    { planStatus: "OTHER" }, { plan: { ...plan, requirements: [{ id: "bad", version: 0 }] } }];
  service(...bad.map((part) => ({ ...plannedBatch, ...part })), { ...scheduled, plan, planStatus: "UPCOMING" });
  for (let i = 0; i <= bad.length; i++) {
    await expect(releaseFlow(installedRoutes, project.id, "session", new AbortController().signal)).rejects.toThrow();
  }
});

it("pins the batch to exact runs and a reviewed digest, with distinct write keys and minimal bodies", async () => {
  const f = service(draft, armed, approval, { ...approval, version: 4, state: "APPROVED", approvedBy: "reviewer",
    actors: [{ id: "reviewer", username: "alice" }] },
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
  expect(screen.getByText("alice")).toBeTruthy();
  confirm("RELEASE");
  await stage("RELEASING");
  expect(screen.queryByText("alice")).toBeNull();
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

it("matches the four roles by ID, reuses a name and drops stale people on refresh and denial", async () => {
  const completed = { ...approval, version: 7, state: "SUCCEEDED", author: "principal-one",
    activatedBy: "principal-one", startedBy: "principal-two", approvedBy: "principal-three", reason: "Checked all three targets" };
  const f = service({ ...completed, actors: [
    { id: "principal-three", username: "alice" }, { id: "principal-one", username: "oliver" }
  ] }, { ...completed, actors: [{ id: "principal-one", username: "renamed" }] }, 403);
  render(view());
  await stage("SUCCEEDED");
  expect(screen.getAllByText("oliver")).toHaveLength(2);
  expect(screen.getByText("Checked all three targets")).toBeTruthy();
  expect(document.body.textContent).not.toContain("principal-");
  fireEvent.click(screen.getByRole("button", { name: /审批人.*alice/ }));
  expect(screen.getByRole("dialog").textContent).toContain("principal-three");
  fireEvent.click(screen.getByRole("button", { name: /发起人.*用户名不可用/ }));
  expect(screen.getByRole("dialog").textContent).toContain("principal-two");
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(screen.queryByText("alice")).toBeNull());
  expect(screen.queryByText("oliver")).toBeNull();
  expect(screen.getAllByText("renamed")).toHaveLength(2);
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(screen.queryByText("renamed")).toBeNull());
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f.mock.calls.map(([path]) => path)).toEqual(Array(3).fill(installedRoutes.devops + "projects/shop/release-flow"));
});

it("rejects unrelated, duplicate or malformed actor data without resolving a directory", async () => {
  const actor = { id: "builder", username: "oliver" };
  const invalid = [null, [], [null], [{ ...actor, id: "outsider" }], [actor, actor],
    [{ ...actor, username: "other@org" }], [{ ...actor, username: "unsafe\u202ename" }]];
  service(...invalid.map((actors) => ({ ...approval, actors })));
  for (let i = 0; i < invalid.length; i++) {
    await expect(releaseFlow(installedRoutes, "shop", "session", new AbortController().signal)).rejects.toThrow("INVALID_RELEASE_FLOW");
  }
});

const templateScope = { scope: { tenantId: "store" }, projectId: "shop" };
const templateRoot = installedRoutes.devops + "projects/shop/release-templates";
const snapshot = { templateId: "tpl-" + "a".repeat(32), name: "Hotfix", version: 2, digest, savedAt: "2026-09-04T00:10:01.123456Z" };
const templates = { ...templateScope, items: [snapshot] };
const revision = { ...templateScope, ...snapshot, graph };
const ref = { templateId: snapshot.templateId, version: 1, contentDigest: "sha256:" + "b".repeat(64) };
const origin = { ...ref, name: snapshot.name };
const templatePath = templateRoot + "?templateId=" + snapshot.templateId + "&version=";
const pickTemplate = async (actionName: string) => {
  await waitFor(() => expect(action(actionName)?.disabled).toBe(false));
  fireEvent.click(action(actionName));
};

it("searches the full template directory locally and resets pagination only when the query changes", async () => {
  const items = Array.from({ length: 12 }, (_, index) => ({
    ...snapshot, templateId: "tpl-" + String(index).padStart(32, "0"), name: "Workflow " + index
  }));
  const f = service(batch, { ...templateScope, items });
  render(view());
  await stage("WAITING_APPROVAL");
  fireEvent.click(action("workflow-templates"));
  await screen.findByText("Workflow 0");
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  const toggle = document.querySelector('[data-search-toggle="template-search"]')!;
  fireEvent.click(toggle);
  expect(screen.getByText("Workflow 11")).toBeTruthy();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: " workflow 0 " } });
  expect(screen.getByText("Workflow 0")).toBeTruthy();
  expect(screen.queryByText("Workflow 11")).toBeNull();
  fireEvent.click(toggle);
  expect(screen.getByText("Workflow 9")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(2);
});

it("copies a running graph into an independently versioned team template without posting any release command", async () => {
  const f = service(batch, { ...templateScope, items: [] }, { ...revision, version: 1 },
    { ...revision, graph: plannedGraph });
  render(view());
  await stage("WAITING_APPROVAL");
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(action("workflow-templates"));
  await pickTemplate("copy-workflow");
  expect(action("APPROVE")).toBeNull();
  for (const invalid of ["", "a ", " a", "two\u202elines", "a".repeat(65)]) {
    choose("template-name", invalid);
    expect(action("save-template").disabled).toBe(true);
  }
  choose("template-name", snapshot.name);
  fireEvent.click(action("save-template"));
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  expect(f).toHaveBeenCalledTimes(2);
  confirm("save-template");
  await waitFor(() => expect(document.querySelector("[data-template-version='1']")).toBeTruthy());
  expect(action("apply-template")).toBeNull();
  await pickTemplate("edit-template");
  expect(document.querySelector("[name=template-name]")).toBeNull();
  expect(action("save-template").disabled).toBe(true);
  fireEvent.click(document.querySelector("[name=template-plan-required]")!);
  confirm("save-template");
  await waitFor(() => expect(document.querySelector("[data-template-version='2']")).toBeTruthy());
  expect(f.mock.calls.slice(1).map(([url]) => url)).toEqual(Array(3).fill(templateRoot));
  const posts = f.mock.calls.slice(2).map(([, init]) => init);
  expect(posts.map(p => JSON.parse(p.body))).toEqual([
    { name: "Hotfix", expectedVersion: 0, graph },
    { name: "Hotfix", templateId: snapshot.templateId, expectedVersion: 1, graph: plannedGraph }
  ]);
  const keys = posts.map(p => p.headers["Idempotency-Key"]);
  expect(keys.every(k => /^console-[a-f0-9]{32}$/.test(k))).toBe(true);
  expect(new Set(keys).size).toBe(2);
});

it("loads an exact historical revision only on confirmation and retains the independent project SAVE boundary", async () => {
  const saved = { ...draft, graph: plannedGraph, version: 2, template: origin };
  const f = service(draft, templates, revision, { ...revision, version: 1, digest: ref.contentDigest, graph: plannedGraph },
    saved, saved, 403);
  render(view());
  await stage("DRAFT");
  fireEvent.click(action("workflow-templates"));
  await pickTemplate("open-template");
  await pickTemplate("older-template");
  await waitFor(() => expect(document.querySelector("[data-template-version='1']")).toBeTruthy());
  expect(action("edit-template")).toBeNull();
  expect(f.mock.calls.slice(1).map(([url]) => url)).toEqual([templateRoot, templatePath + "2", templatePath + "1"]);
  confirm("apply-template");
  expect(f).toHaveBeenCalledTimes(4);
  expect(document.querySelector<HTMLInputElement>("[name=plan-required]")?.checked).toBe(true);
  expect(document.querySelector("[data-loaded-template='1']")?.textContent).toContain("Hotfix");
  expect(document.activeElement).toBe(action("workflow-templates"));
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(5));
  expect(JSON.parse(f.mock.calls[4]![1].body)).toEqual({ action: "SAVE", graph: plannedGraph, expectedVersion: 1, template: ref });
  await waitFor(() => expect(document.querySelector("[data-loaded-template]")).toBeNull());
  const proof = () => document.querySelector("[data-template-origin='1']");
  expect(proof()?.textContent).toContain("Hotfix v1");
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(action("refresh").disabled).toBe(false));
  expect(proof()?.textContent).toContain(ref.contentDigest);
  expect(proof()?.textContent).toContain(ref.templateId);
  fireEvent.click(action("ACTIVATE"));
  expect(screen.getByRole("dialog").textContent).toContain("Hotfix v1");
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(proof()).toBeNull());
  expect(document.body.textContent).not.toContain("Hotfix");
  expect(f).toHaveBeenCalledTimes(7);
});

it("clears the origin on edits and does not infer a revision by undoing the change", async () => {
  const f = service({ ...draft, template: origin }, { ...draft, version: 2 });
  render(view());
  await stage("DRAFT");
  expect(document.querySelector("[data-template-origin]")).toBeTruthy();
  for (let i = 0; i < 2; i++) fireEvent.click(document.querySelector("[name=plan-required]")!);
  expect(document.querySelector("[data-template-origin]")).toBeNull();
  expect(document.querySelector("[data-custom-draft]")).toBeTruthy();
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(document.querySelector("[data-custom-draft]")).toBeNull());
  expect(JSON.parse(f.mock.calls[1]![1].body)).toEqual({ action: "SAVE", graph, expectedVersion: 1 });
  expect(document.querySelector("[data-template-origin]")).toBeNull();
});

it("shows the frozen template in my approval and its confirmation without reloading the template library", async () => {
  const f = service({ ...task, flow: { ...batch, template: origin } });
  render(review());
  await reviewStatus("READY");
  expect(document.querySelector("[data-template-origin]")?.textContent).toContain(ref.contentDigest);
  fireEvent.click(action("APPROVE"));
  expect(screen.getByRole("dialog").textContent).toContain("Hotfix v1");
  expect(f).toHaveBeenCalledTimes(1);
});

it("rejects malformed origins and refuses to acknowledge a save against a different graph or template", async () => {
  const load = (save = false) => releaseFlow(installedRoutes, project.id, "subject", new AbortController().signal,
    save ? { action: "SAVE", expectedVersion: 0, graph, template: ref } : undefined);
  const bad = [null, ref, { ...origin, version: 0 }, { ...origin, templateId: "not-a-template" },
    { ...origin, contentDigest: "wrong" }, { ...origin, name: "\u202edanger" }, { ...origin, unknown: true }];
  service(...bad.map(template => ({ ...draft, template })), { ...empty, template: origin }, draft,
    { ...draft, template: { ...origin, version: 2 } }, { ...draft, template: origin, graph: plannedGraph },
    { ...draft, template: origin, graph: { ...graph, edges: [...graph.edges].reverse() } });
  for (let i = 0; i <= bad.length; i++) await expect(load()).rejects.toThrow();
  for (let i = 0; i < 4; i++) await expect(load(true)).rejects.toThrow();
});

it("keeps the original template intent on a lost response and drops it after a conflict without silent resubmission", async () => {
  const f = service(empty, { ...templateScope, items: [] }, 503, 409, templates);
  render(view());
  await stage("EMPTY");
  fireEvent.click(action("workflow-templates"));
  await pickTemplate("create-template");
  choose("template-name", "Hotfix");
  confirm("save-template");
  await screen.findByRole("alert");
  confirm("save-template");
  await waitFor(() => expect(action("save-template")).toBeNull());
  expect(action("open-template")).toBeNull();
  expect(f.mock.calls[3]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[2]![1].headers["Idempotency-Key"]);
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(action("refresh-templates"));
  await waitFor(() => expect(action("open-template")).toBeTruthy());
  expect(f.mock.calls[4]![1].method).toBe("GET");
});

it("shows a read-only template when closed and removes all revision evidence after access loss", async () => {
  const f = service(draft, templates, revision, 403, 401);
  render(view(true));
  await stage("DRAFT");
  fireEvent.click(action("workflow-templates"));
  await pickTemplate("open-template");
  await waitFor(() => expect(document.querySelector("[data-template-version]")).toBeTruthy());
  for (const key of ["apply-template", "copy-workflow", "edit-template", "save-template"]) expect(action(key)).toBeNull();
  fireEvent.click(action("older-template"));
  expect(document.body.textContent).not.toContain("Hotfix");
  await screen.findByRole("alert");
  expect(document.querySelector("[data-template-version]")).toBeNull();
  expect(document.body.textContent).not.toContain(snapshot.digest);
  fireEvent.click(action("refresh-templates"));
  await waitFor(() => expect(expire).toHaveBeenCalledWith("subject"));
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("rejects foreign, unordered, duplicate and malformed workflow assets and unverified graph revisions", async () => {
  const second = { ...snapshot, name: "hotfix", templateId: "tpl-" + "b".repeat(32) };
  const rejected = [
    { ...templates, projectId: "other" }, { ...templates, scope: { tenantId: "other" } },
    ...[[snapshot, snapshot], [second, snapshot], [snapshot, { ...second, name: snapshot.name }],
      [{ ...snapshot, name: "\u2069x" }], [{ ...snapshot, templateId: "tpl-mine" }], [{ ...snapshot, version: 0 }],
      [{ ...snapshot, savedAt: "2026-01-01T00:00:00+01:00" }], [{ ...snapshot, digest: "a" }],
      Array.from({ length: 17 }, (_, n) => ({ ...snapshot, templateId: "tpl-" + String(n).padStart(32, "0"), name: String(n) }))]
      .map(items => ({ ...templateScope, items }))
  ];
  const bad = [{ ...revision, name: "unrelated" }, { ...revision, version: 3 },
    { ...revision, graph: { ...graph, edges: [] } }, { ...revision, graph: { ...graph, planRequired: false } },
    { ...revision, graph: { ...graph, command: "unsupported" } }, { ...revision, digest: "sha256:" + "f".repeat(64) }];
  service(...rejected, ...bad, { ...templates, items: [snapshot, second] });
  const client = releaseTemplates("store", "shop", "subject", installedRoutes);
  const { signal } = new AbortController();
  for (let i = 0; i < rejected.length; i++) await expect(client.list(signal)).rejects.toThrow();
  for (let i = 0; i < bad.length; i++) await expect(client.read(snapshot, 2, signal)).rejects.toThrow();
  expect(await client.list(signal)).toEqual([snapshot, second]);
  expect(templateName("🧪".repeat(64))).toBe(true);
  expect(templateName("a\nb")).toBe(false);
});

const taskPin = (id: string, version = 1) => ({
  id: "team-" + id.repeat(32), version, definitionDigest: "sha256:" + String(version).repeat(64)
});
const pair = taskPin("a"), solo = taskPin("b");
function team(pin: typeof pair, minimumPipelines: number, name: string) {
  const active = { ...pin, state: "ACTIVE", minimumPipelines, author: "creator" };
  return { ...templateScope, id: pin.id, revision: pin.version * 2, name, action: "APPROVE", actor: "reviewer",
    reason: "reviewed", recordedAt: "2027-01-22T02:00:00Z", latest: active, active };
}
const twoPipelines = team(pair, 2, "Pair");
const onePipeline = team(solo, 1, "Single");
const withPending = { ...twoPipelines, revision: 3, action: "SUBMIT", actor: "creator",
  latest: { ...twoPipelines.active, ...taskPin("a", 2), state: "PENDING", minimumPipelines: 3 } };
const catalog = { ...templateScope, items: [withPending, onePipeline] };
const upgraded = { ...templateScope, items: [team(taskPin("a", 2), 1, "Pair"), onePipeline] };
const inactive = { ...templateScope, items: [{ ...twoPipelines, action: "REVOKE", revision: 3,
  active: undefined, latest: { ...twoPipelines.latest, state: "REVOKED" } }, onePipeline] };
function gating(...pins: typeof pair[]) {
  const nodes = pins.map((task, i) => ({ id: "plan_check" + (i + 1), kind: "PLAN_CHECK" as const, x: 24, y: 297 + 124 * i, task }));
  return { ...plannedGraph, nodes: [...graph.nodes, ...nodes],
    edges: [...graph.edges, ...nodes.map(n => ({ from: n.id, to: "retry" }))] };
}
const withTasks = gating(pair, solo);
const waiting = (input: typeof graph) => input.nodes.map(n => ({ nodeId: n.id, state: "WAITING" }));
const taskFlow = { ...scheduled, graph: withTasks, steps: waiting(withTasks), template: origin };
const freeze = (blocked: boolean) => ({
  ...plannedBatch, graph: withTasks, state: blocked ? "BLOCKED" : "WAITING_APPROVAL",
  steps: withTasks.nodes.map(n => ({ nodeId: n.id, state: n.kind === "PLAN_CHECK" ?
    blocked && n.id === "plan_check1" ? "BLOCKED" : "SUCCEEDED" :
    n.kind === "VERIFY" ? "SUCCEEDED" : blocked ? "SKIPPED" : "WAITING" })),
  planChecks: [twoPipelines, onePipeline].map(({ name, active }, i) => ({
    nodeId: "plan_check" + (i + 1), id: active.id, version: active.version, name, definitionDigest: active.definitionDigest,
    minimumPipelines: active.minimumPipelines, status: blocked && !i ? "BLOCKED" : "PASSED",
    failedIds: blocked && !i ? ["shipping"] : [], inputDigest: digest
  }))
});
const afterTaskRead = async (state?: string) => waitFor(() =>
  expect(document.querySelector("[data-task-issue]")?.getAttribute("data-task-issue")).toBe(state));
const taskSelector = () => document.querySelector<HTMLSelectElement>("select[name=plan-check-task]");
async function pickTask(id: string, replace = false) {
  const add = document.querySelector<HTMLButtonElement>("[data-add=PLAN_CHECK]")!;
  if (!replace && add.closest("[hidden]")) fireEvent.click(screen.getByRole("button", { name: /添加节点|Add node/ }));
  fireEvent.click(replace ? action("replace-plan-task") : add);
  await waitFor(() => expect(taskSelector()).toBeTruthy());
  choose("plan-check-task", id);
  fireEvent.click(document.querySelector("[data-confirm=add-plan-check]")!);
}

it("adds only the active task, wiring its own root to the same join and saving only the exact pin", async () => {
  const repeat = gating(pair);
  const f = service(draft, catalog, { ...draft, version: 2, graph: repeat, steps: waiting(repeat) }, catalog);
  render(view());
  await stage("DRAFT");
  expect(document.querySelector<HTMLButtonElement>("[data-add=PLAN_CHECK]")!.disabled).toBe(true);
  const checkbox = document.querySelector<HTMLInputElement>("[name=plan-required]")!;
  fireEvent.click(checkbox);
  expect(f).toHaveBeenCalledTimes(1);
  await pickTask(pair.id);
  expect(f.mock.calls[1]![0]).toBe(installedRoutes.devops + "projects/shop/team-tasks");
  expect(document.querySelector<HTMLSelectElement>("[name=next-node]")!.value).toBe("retry");
  expect(checkbox.disabled).toBe(true);
  expect(document.querySelector("[data-node-id=plan_check1]")?.textContent).toContain("Pair · v1");
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(action("ACTIVATE").disabled).toBe(false));
  expect(JSON.parse(f.mock.calls[2]![1].body)).toEqual({ action: "SAVE", expectedVersion: 1, graph: repeat });
  expect(f).toHaveBeenCalledTimes(4);
});

it("aborts a dismissed picker, keeps the graph untouched and never carries its catalog into a plain plan", async () => {
  const f = service(empty);
  let finish!: (r: Response) => void;
  f.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  render(view());
  await stage("EMPTY");
  const toggle = document.querySelector("[name=plan-required]")!;
  fireEvent.click(toggle);
  const add = document.querySelector<HTMLButtonElement>("[data-add=PLAN_CHECK]")!;
  if (add.closest("[hidden]")) fireEvent.click(screen.getByRole("button", { name: /添加节点|Add node/ }));
  fireEvent.click(add);
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  fireEvent.click(within(screen.getByRole("dialog").querySelector("header")!).getByRole("button", { name: /取消|Cancel/ }));
  expect(f.mock.calls[1]![1].signal.aborted).toBe(true);
  await act(async () => finish(Response.json(catalog)));
  fireEvent.click(toggle);
  fireEvent.click(toggle);
  expect(taskSelector()).toBeNull();
  expect(document.querySelector("[data-node-id=plan_check1]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("does not silently migrate a task in a saved template, and drops template origin after an explicit replacement", async () => {
  const f = service({ ...taskFlow, state: "DRAFT" }, upgraded, upgraded);
  render(view());
  await stage("DRAFT");
  await afterTaskRead("changed");
  expect(action("ACTIVATE").disabled).toBe(true);
  expect(document.querySelector("[data-template-origin]")).toBeTruthy();
  choose("selected-node", "plan_check1");
  await pickTask(pair.id, true);
  expect(document.querySelector("[data-custom-draft]")).toBeTruthy();
  expect(document.querySelector("[data-node-id=plan_check1]")?.textContent).toContain("Pair · v2");
  expect(action("SAVE").disabled).toBe(false);
  expect(f.mock.calls.every(([, request]) => !request.body)).toBe(true);
});

it("keeps too demanding tasks in drafts but refuses activation and template saves until more pipelines join", async () => {
  const one = gating(pair);
  const high = { ...templateScope, items: [team(pair, 3, "Pair")] };
  const f = service({ ...draft, graph: one, steps: waiting(one) }, high, { ...templateScope, items: [] }, high);
  render(view());
  await stage("DRAFT");
  await afterTaskRead("excessive");
  expect(action("ACTIVATE").disabled).toBe(true);
  fireEvent.click(action("workflow-templates"));
  await pickTemplate("copy-workflow");
  choose("template-name", "Custom");
  await afterTaskRead("excessive");
  expect(action("save-template").disabled).toBe(true);
  expect(document.querySelector<HTMLInputElement>("[name=template-plan-required]")?.disabled).toBe(true);
  addVerification();
  choose("node-pipeline", "warehouse");
  choose("next-node", "retry");
  expect(action("save-template").disabled).toBe(false);
  fireEvent.click(action("save-template"));
  expect(screen.getByRole("dialog").textContent).toContain("Pair · v1");
  expect(f).toHaveBeenCalledTimes(4);
});

it("requires distinct pinned tasks, an enabled plan and a shared join without counting checks as pipelines", async () => {
  const four = gating(pair, solo, taskPin("c"), taskPin("d"));
  expect(activationIssue(four)).toBeUndefined();
  expect(activationIssue(connect(four, "plan_check1", "review"))).toBe("join");
  expect(connect(four, "plan_check1", "release")).toBe(four);
  expect(connect(four, "verify1", "plan_check2")).toBe(four);
  const malformed = [{ ...four, planRequired: undefined }, gating(pair, taskPin("a", 2)),
    gating(pair, solo, taskPin("c"), taskPin("d"), taskPin("e")),
    ...[null, undefined, { ...pair, id: "bad" }, { ...pair, version: 0 }, { ...pair, definitionDigest: "bad" },
      { ...pair, name: "unsafe" }].map(task => ({ ...four, nodes: four.nodes.map(n => n.id === "plan_check1" ? { ...n, task } : n) })),
    { ...graph, nodes: graph.nodes.map(n => ({ ...n, task: pair })) }];
  const signal = new AbortController().signal;
  const f = service(...malformed.map(graph => ({ ...draft, graph, steps: waiting(graph as typeof plannedGraph) })));
  for (const input of malformed) {
    await expect(releaseFlow(installedRoutes, project.id, "subject", signal)).rejects.toThrow();
    await expect(releaseFlow(installedRoutes, project.id, "subject", signal, {
      expectedVersion: 1, action: "SAVE", graph: input as typeof plannedGraph
    })).rejects.toThrow();
  }
  expect(f).toHaveBeenCalledTimes(malformed.length);
});

const pinnedUpdate = {
  ...taskFlow, graph: gating(taskPin("a", 2), solo), template: undefined,
  activatedBy: "reviewer", reason: "Changed threshold", version: 3
};
const repin = { action: "REPIN" as const, expectedVersion: 2, teamTasks: [taskPin("a", 2), solo], reason: pinnedUpdate.reason };
const updateButton = () => document.querySelector<HTMLButtonElement>("[data-confirm=REPIN]");

it("rechecks all versions in node order and confirms a same-task update without deactivation or a new release", async () => {
  const f = service(taskFlow, catalog, upgraded, pinnedUpdate, upgraded);
  render(view());
  await stage("ARMED");
  await afterTaskRead();
  expect(action("DEACTIVATE").disabled).toBe(true);
  fireEvent.click(action("REPIN"));
  await waitFor(() => expect(updateButton()).toBeTruthy());
  expect(screen.getByRole("dialog").textContent).toContain("Pair · v1 → v2");
  expect(screen.getByRole("dialog").textContent).toContain("Single · v1");
  expect(action("START").disabled).toBe(true);
  expect(updateButton()?.disabled).toBe(true);
  choose("repin-reason", "x".repeat(241));
  expect(updateButton()?.disabled).toBe(true);
  choose("repin-reason", "  " + pinnedUpdate.reason + "  ");
  fireEvent.click(updateButton()!);
  await waitFor(() => expect(document.querySelector("[data-template-origin]")).toBeNull());
  await waitFor(() => expect(action("START").disabled).toBe(false));
  expect(document.body.textContent).toContain(pinnedUpdate.reason);
  expect(f.mock.calls.map(([url]) => url.split("/").at(-1))).toEqual(
    ["release-flow", "team-tasks", "team-tasks", "release-flow", "team-tasks"]);
  expect(f.mock.calls[3]![1].headers["Idempotency-Key"]).toBeTruthy();
  expect(f.mock.calls.filter(([, req]) => req.body).map(([, req]) => JSON.parse(req.body))).toEqual([repin]);
});

it.each([catalog, inactive, { ...templateScope, items: [team(taskPin("a", 2), 3, "Pair"), onePipeline] }, 403])(
  "never confirms unchanged, missing, excessive or unauthorized replacement tasks %#", async response => {
    const f = service(taskFlow, upgraded, response);
    render(view());
    await stage("ARMED");
    await afterTaskRead("changed");
    expect(action("START").disabled).toBe(true);
    fireEvent.click(action("REPIN"));
    await waitFor(() => expect(f).toHaveBeenCalledTimes(3));
    expect(updateButton()).toBeNull();
    expect(f.mock.calls.some(([, req]) => req.body)).toBe(false);
  });

it("locks stale commands after a repin conflict and offers no update while closed", async () => {
  const f = service(taskFlow, upgraded, upgraded, 409, taskFlow, upgraded);
  const { rerender } = render(view());
  await stage("ARMED");
  await afterTaskRead("changed");
  fireEvent.click(action("REPIN"));
  await waitFor(() => expect(updateButton()).toBeTruthy());
  choose("repin-reason", pinnedUpdate.reason);
  fireEvent.click(updateButton()!);
  await waitFor(() => expect(action("refresh").disabled).toBe(false));
  expect(action("REPIN")).toBeNull();
  expect(action("START").disabled).toBe(true);
  fireEvent.click(action("refresh"));
  await afterTaskRead("changed");
  rerender(view(true));
  expect(action("REPIN")).toBeNull();
  expect(action("START").disabled).toBe(true);
  expect(f.mock.calls.filter(([, req]) => req.body)).toHaveLength(1);
});

it("rejects a reordered, partial or unchanged repin command and a receipt with altered scope, topology or origin", async () => {
  const bad = [{ ...pinnedUpdate, template: origin }, { ...pinnedUpdate, author: "other" },
    { ...pinnedUpdate, version: 4 }, { ...pinnedUpdate, reason: "Different reason" },
    { ...pinnedUpdate, graph: gating(taskPin("a", 3), solo) }, { ...pinnedUpdate, graph: { ...pinnedUpdate.graph,
      nodes: pinnedUpdate.graph.nodes.map(n => ({ ...n, x: 0 })) } }];
  const f = service(...bad);
  const read = (teamTasks: typeof pair[]) => releaseFlow(installedRoutes, project.id, "subject", new AbortController().signal,
    { ...repin, teamTasks }, { ...taskFlow, state: "ARMED", candidates: [], steps: [] });
  for (const pins of [[pair, solo], [solo, taskPin("a", 2)], [taskPin("a", 2)], [taskPin("c", 2), solo]]) {
    await expect(read(pins)).rejects.toThrow();
  }
  expect(f).toHaveBeenCalledTimes(0);
  for (let i = 0; i < bad.length; i++) await expect(read(repin.teamTasks)).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(bad.length);
});

it("uses only the frozen checks for a blocked batch, distinguishing them from repository runs", async () => {
  const f = service({ ...taskFlow, template: undefined }, catalog, schedule, freeze(true));
  render(view());
  await stage("ARMED");
  await afterTaskRead();
  startPlan();
  expect(screen.getByRole("dialog").textContent).toContain("Pair · v1");
  fireEvent.click(action("load-plan"));
  await planCheck("ready");
  fireEvent.click(document.querySelector("[data-confirm=START]")!);
  await stage("BLOCKED");
  const failed = document.querySelector("[data-plan-node=plan_check1][data-plan-status=BLOCKED]")!;
  expect(document.querySelector("[data-plan-status=UPCOMING] p")).toBeNull();
  expect(failed.querySelector("[data-failed-id=shipping]")?.textContent).toContain("shipping · v3");
  expect(failed.textContent).toContain(pair.definitionDigest);
  expect(failed.textContent).toContain(digest);
  expect(action("APPROVE")).toBeNull();
  expect(action("REPIN")).toBeNull();
  expect(document.querySelectorAll("[data-workflow] [data-pipeline]")).toHaveLength(2);
  expect(document.querySelectorAll("[data-step-state=SKIPPED]")).toHaveLength(4);
  fireEvent.click(document.querySelector("[data-node-id=plan_check2]")!);
  expect(document.querySelector("[data-plan-node=plan_check2][data-plan-status=PASSED]")).toBeTruthy();
  expect(document.querySelector("[data-failed-id]")).toBeNull();
  fireEvent.click(action("workflow-design"));
  expect(document.querySelector("[data-node-id=plan_check1]")?.textContent).toContain("Pair · v1");
  expect(f).toHaveBeenCalledTimes(4);
  expect(JSON.parse(f.mock.calls[3]![1].body)).toEqual({ action: "START", expectedVersion: 2, plan,
    inputs: armed.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId })) });
});

it("preserves frozen proof for the independent reviewer without loading any live team tasks", async () => {
  const f = service({ ...task, flow: freeze(false) });
  render(review());
  await reviewStatus("READY");
  expect(document.querySelectorAll("[data-plan-node][data-plan-status=PASSED]")).toHaveLength(2);
  fireEvent.click(action("APPROVE"));
  expect(screen.getByRole("dialog").textContent).toContain(pair.definitionDigest);
  expect(f).toHaveBeenCalledTimes(1);
});

it("fails closed on foreign or mismatched plan evidence, incoherent steps and early results", async () => {
  const blocked = freeze(true);
  const [a, b] = blocked.planChecks;
  const malformed = [
    { ...taskFlow, planChecks: blocked.planChecks }, { ...plannedBatch, planChecks: [] },
    { ...blocked, planChecks: undefined }, { ...blocked, planChecks: [b, a] }, { ...blocked, state: "WAITING_APPROVAL" },
    { ...blocked, steps: blocked.steps.slice(1) },
    ...["plan_check1", "review", "verify1"].map(nodeId => ({ ...blocked, steps: blocked.steps.map(s =>
      s.nodeId === nodeId ? { ...s, state: "WAITING" } : s) })),
    ...[{ id: solo.id }, { version: 2 }, { nodeId: "wrong" }, { definitionDigest: digest }, { name: "" },
      { failedIds: [] }, { failedIds: ["tax", "shipping"] }, { failedIds: ["tax", "tax"] }, { failedIds: ["foreign"] },
      { minimumPipelines: 3 }, { inputDigest: solo.definitionDigest }].map(overrides =>
      ({ ...blocked, planChecks: [{ ...a, ...overrides }, b] }))];
  service(...malformed);
  for (let i = 0; i < malformed.length; i++) {
    await expect(releaseFlow(installedRoutes, project.id, "subject", new AbortController().signal)).rejects.toThrow();
  }
});

const requireInventory = "REQUIRE_INVENTORY_V1", noLocal = "NO_LOCAL_REPLACEMENTS_V1";
const inventoryId = "inventory_check1";
function inventoryGraph(source = graph, policy: InventoryPolicy = noLocal): Graph {
  const gate = source.nodes.find(n => n.kind === "CONDITION") ?? source.nodes.find(n => n.kind === "APPROVAL")!;
  const node = { id: inventoryId, kind: "INVENTORY_CHECK" as const, x: 24, y: 297, inventoryPolicy: policy };
  return { ...source, nodes: [...source.nodes, node], edges: [...source.edges, { from: node.id, to: gate.id }] };
}
const strictGraph = inventoryGraph();
const receiptSignature = "sha256:" + "f".repeat(64);
const inventoryResults = (policy: InventoryPolicy = noLocal, local: number | null = 0) => {
  const reason = local === null ? "NO_INVENTORY" : policy === noLocal && local > 0 ? "LOCAL_REPLACEMENT" : "VERIFIED";
  const status = reason === "VERIFIED" ? "PASSED" : "BLOCKED";
  const items = batch.candidates.map(({ pipelineId, runId, manifestDigest }, i) => ({
    pipelineId, runId, manifestDigest, signatureDigest: i ? receiptSignature : digest,
    status: i ? status : "PASSED", reason: i ? reason : "VERIFIED",
    ...(!i || local !== null ? { localReplacements: i ? local : 0 } : {})
  }));
  return { nodeId: inventoryId, policy, status, items };
};

function inventoryBatch(local: number | null = 0, policy: InventoryPolicy = noLocal, planBlocked?: boolean) {
  const input = planBlocked === undefined ? batch : freeze(planBlocked);
  const graph = inventoryGraph(input.graph, policy);
  const inventoryCheck = inventoryResults(policy, local);
  const blocked = inventoryCheck.status === "BLOCKED" || planBlocked;
  const steps = graph.nodes.map(n => ({ nodeId: n.id, state:
    n.kind === "VERIFY" ? "SUCCEEDED" : n.kind === "INVENTORY_CHECK" ?
      inventoryCheck.status === "PASSED" ? "SUCCEEDED" : "BLOCKED" :
    n.kind === "PLAN_CHECK" ? n.id === "plan_check1" && planBlocked ? "BLOCKED" : "SUCCEEDED" :
    blocked ? "SKIPPED" : n.kind === "CONDITION" ? "SUCCEEDED" : n.kind === "STOP" ? "SKIPPED" : "WAITING"
  }));
  return { ...input, graph, inventoryCheck, state: blocked ? "BLOCKED" : "WAITING_APPROVAL", steps };
}

it("adds a single inventory root without a plan, edits the policy and starts only on explicit confirmation", async () => {
  const strict = { graph: strictGraph, steps: waiting(strictGraph) };
  const f = service(draft, { ...draft, ...strict, version: 2 }, { ...armed, ...strict, version: 3 },
    { ...inventoryBatch(1), version: 4 });
  render(view());
  await stage("DRAFT");
  const add = document.querySelector<HTMLButtonElement>("[data-add=INVENTORY_CHECK]")!;
  if (add.closest("[hidden]")) fireEvent.click(screen.getByRole("button", { name: /添加节点|Add node/ }));
  fireEvent.click(add);
  expect(add.disabled).toBe(true);
  expect(document.querySelector<HTMLInputElement>("[name=plan-required]")!.checked).toBe(false);
  expect(document.querySelector<HTMLSelectElement>("[name=next-node]")!.value).toBe("retry");
  expect(document.querySelector<HTMLSelectElement>("[name=inventory-policy]")!.value).toBe(requireInventory);
  choose("inventory-policy", noLocal);
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(action("ACTIVATE").disabled).toBe(false));
  expect(JSON.parse(f.mock.calls[1]![1].body)).toEqual({ action: "SAVE", expectedVersion: 1, graph: strictGraph });
  for (const key of ["ACTIVATE", "START"]) {
    fireEvent.click(action(key));
    const dialog = screen.getByRole("dialog");
    expect(dialog.querySelector("[data-inventory-policy]")?.getAttribute("data-inventory-policy")).toBe(noLocal);
    expect(dialog.querySelector("[data-inventory-check]")).toBeNull();
    fireEvent.click(dialog.querySelector(`[data-confirm="${key}"]`)!);
    await stage(key === "ACTIVATE" ? "ARMED" : "BLOCKED");
  }
  expect(JSON.parse(f.mock.calls[3]![1].body)).toEqual({ action: "START", expectedVersion: 3,
    inputs: armed.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId })) });
  expect(document.querySelector("[data-inventory-check=inventory_check1][data-inventory-status=BLOCKED]")).toBeTruthy();
  expect(document.querySelector("[data-inventory-pipeline=tax][data-inventory-reason=LOCAL_REPLACEMENT]")).toBeTruthy();
  expect(document.querySelectorAll("[data-step-state=SKIPPED]")).toHaveLength(4);
  expect(action("APPROVE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
});

it("loads the inventory policy from the exact historical template and makes a changed policy a custom graph", async () => {
  const old = inventoryGraph(graph, requireInventory);
  const f = service(draft, templates, { ...revision, graph: strictGraph },
    { ...revision, version: 1, graph: old, digest: origin.contentDigest },
    { ...draft, version: 2, graph: strictGraph, steps: waiting(strictGraph) });
  render(view());
  await stage("DRAFT");
  await pickTemplate("workflow-templates");
  await pickTemplate("open-template");
  await pickTemplate("older-template");
  await waitFor(() => expect(document.querySelector("[data-template-version='1']")).toBeTruthy());
  fireEvent.click(action("apply-template"));
  expect(screen.getByRole("dialog").querySelector("[data-inventory-policy]")?.getAttribute("data-inventory-policy")).toBe(requireInventory);
  fireEvent.click(document.querySelector("[data-confirm=apply-template]")!);
  expect(document.querySelector("[data-loaded-template='1']")).toBeTruthy();
  choose("selected-node", inventoryId);
  expect(document.querySelector<HTMLSelectElement>("[name=inventory-policy]")!.value).toBe(requireInventory);
  choose("inventory-policy", noLocal);
  expect(document.querySelector("[data-loaded-template]")).toBeNull();
  expect(document.querySelector("[data-custom-draft]")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(action("SAVE"));
  await waitFor(() => expect(action("ACTIVATE").disabled).toBe(false));
  expect(JSON.parse(f.mock.calls[4]![1].body)).toEqual({ action: "SAVE", expectedVersion: 1, graph: strictGraph });
});

it.each([[null, false], [0, true], [2, true]] as const)(
  "settles plan and inventory roots independently (local count %s, plan blocked %s)", async (local, planBlocked) => {
    const f = service(inventoryBatch(local, noLocal, planBlocked));
    render(view());
    await stage("BLOCKED");
    const inventory = document.querySelector<HTMLButtonElement>("[data-node-id=inventory_check1]")!;
    expect(inventory.dataset.stepState).toBe(local === 0 ? "SUCCEEDED" : "BLOCKED");
    expect(document.querySelector("[data-node-id=plan_check1]")?.getAttribute("data-step-state")).toBe(planBlocked ? "BLOCKED" : "SUCCEEDED");
    expect(document.querySelectorAll("[data-step-state=SKIPPED]")).toHaveLength(4);
    expect(document.querySelectorAll("[data-workflow] [data-pipeline]")).toHaveLength(2);
    fireEvent.click(inventory);
    const item = document.querySelector("[data-inventory-pipeline=tax]")!;
    expect(item.getAttribute("data-inventory-reason")).toBe(local === null ? "NO_INVENTORY" : local ? "LOCAL_REPLACEMENT" : "VERIFIED");
    fireEvent.click(item.querySelector("summary")!);
    expect(item.querySelector("[data-inventory-signature]")?.textContent).toBe(receiptSignature);
    expect(item.textContent).toContain(armed.candidates[1]!.runId);
    fireEvent.click(document.querySelector("[data-node-id=plan_check1]")!);
    expect(document.querySelector("[data-inventory-check]")).toBeNull();
    expect(document.querySelector("[data-plan-node=plan_check1]")).toBeTruthy();
    expect(f).toHaveBeenCalledTimes(1);
  });

it("shows frozen publication proof in review and confirmation even without a release plan, clearing on access loss", async () => {
  const f = service({ ...task, flow: inventoryBatch(256, requireInventory) }, 403);
  render(review());
  await reviewStatus("READY");
  expect(document.querySelector("[data-inventory-pipeline=tax][data-inventory-reason=VERIFIED]")?.textContent).toContain("256");
  fireEvent.click(action("APPROVE"));
  expect(screen.getByRole("dialog").querySelector("[data-inventory-pipeline=tax] [data-inventory-signature]")?.textContent).toBe(receiptSignature);
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  fireEvent.click(action("refresh-review"));
  await reviewStatus("accessLost");
  expect(document.querySelector("[data-inventory-check]")).toBeNull();
  expect(document.body.textContent).not.toContain(receiptSignature);
  expect(action("APPROVE")).toBeNull();
});

it("keeps the 17th node for an independent inventory root, without relaxing the plan or repository limits", async () => {
  const base = inventoryGraph(gating(pair, solo, taskPin("c"), taskPin("d")));
  const extra = Array.from({ length: 6 }, (_, i) => ({ id: "repo" + i, kind: "VERIFY" as const,
    pipelineId: "other-" + i, x: 24, y: 700 + 124 * i }));
  const full = { ...base, nodes: [...base.nodes, ...extra], edges: [...base.edges, ...extra.map(n => ({ from: n.id, to: "retry" }))] };
  expect(full.nodes).toHaveLength(17);
  expect(activationIssue(full)).toBeUndefined();
  expect(activationIssue(connect(full, inventoryId, "review"))).toBe("join");
  expect(connect(full, inventoryId, "release")).toBe(full);
  expect(connect(full, "verify1", inventoryId)).toBe(full);
  const flat = canvasLayout({ ...full, nodes: full.nodes.map(n => ({ ...n, x: 0, y: 0 })) });
  expect(new Set(flat.nodes.map(n => n.x + "/" + n.y)).size).toBe(17);
  const api = releaseTemplates("store", project.id, "subject", installedRoutes);
  const signal = new AbortController().signal;
  const f = service({ ...revision, graph: full });
  await expect(api.read(snapshot, 2, signal)).resolves.toMatchObject({ graph: full });
  const malformed = [{ ...full, nodes: [...full.nodes, { id: "last", kind: "STOP", x: 0, y: 0 }] },
    { ...strictGraph, nodes: [...strictGraph.nodes, { ...strictGraph.nodes.at(-1), id: "second" }] },
    { ...graph, nodes: graph.nodes.map(n => ({ ...n, inventoryPolicy: noLocal })) },
    ...[{ inventoryPolicy: undefined }, { inventoryPolicy: "CUSTOM" }, { task: pair }, { pipelineId: "orders" },
      { condition: "HAS_RETRY" }, { path: "hidden" }].map(fields => ({
      ...strictGraph, nodes: strictGraph.nodes.map(n => n.id === inventoryId ? { ...n, ...fields } : n)
    }))];
  for (const bad of malformed) {
    await expect(releaseFlow(installedRoutes, project.id, "subject", signal,
      { action: "SAVE", graph: bad as Graph, expectedVersion: 1 })).rejects.toThrow();
  }
  expect(f).toHaveBeenCalledTimes(1);
});

it("requires complete ordered inventory receipts with the exact policy, candidate, verdict and step for this batch", async () => {
  const ok = inventoryBatch(), blocked = inventoryBatch(null, requireInventory);
  const proof = ok.inventoryCheck;
  const [first, second] = proof.items;
  const wrong = [
    { ...ok, inventoryCheck: undefined }, { ...batch, inventoryCheck: proof }, { ...empty, inventoryCheck: proof },
    { ...armed, graph: strictGraph, inventoryCheck: proof, steps: waiting(strictGraph) },
    { ...ok, steps: ok.steps.slice(0, -1) }, { ...blocked, state: "WAITING_APPROVAL" },
    ...["verify2", "stop", "review", inventoryId].map(id => ({ ...blocked, steps: blocked.steps.map(s =>
      s.nodeId === id ? { ...s, state: "WAITING" } : s) })),
    ...[{ policy: requireInventory }, { nodeId: "verify1" }, { status: "BLOCKED" }, { items: [first] },
      { items: [second, first] }, { items: [first, first] }].map(fields => ({ ...ok, inventoryCheck: { ...proof, ...fields } })),
    ...[{ pipelineId: "other" }, { runId: first!.runId }, { manifestDigest: receiptSignature },
      { signatureDigest: undefined }, { signatureDigest: "bad" }, { status: "BLOCKED" }, { reason: "UNKNOWN" },
      { localReplacements: undefined }, { localReplacements: 1 }, { localReplacements: -1 }, { localReplacements: .5 },
      { path: "hidden" }].map(fields => ({ ...ok, inventoryCheck: { ...proof, items: [first, { ...second, ...fields }] } })),
    inventoryBatch(257, requireInventory),
    { ...blocked, inventoryCheck: { ...blocked.inventoryCheck, items: [first, { ...blocked.inventoryCheck.items[1], localReplacements: 0 }] } },
    { ...blocked, inventoryCheck: { ...inventoryResults(noLocal, 1), policy: requireInventory } }
  ];
  const signal = new AbortController().signal;
  service(...wrong);
  for (let i = 0; i < wrong.length; i++) await expect(releaseFlow(installedRoutes, project.id, "subject", signal)).rejects.toThrow();
  service({ ...task, flow: { ...ok, inventoryCheck: undefined } });
  await expect(releaseReview(installedRoutes, project.id, "subject", signal)).rejects.toThrow();
});

it("binds both new and updated templates to the saved inventory policy", async () => {
  const api = releaseTemplates("store", project.id, "subject", installedRoutes);
  const signal = new AbortController().signal;
  const original = inventoryGraph(graph, requireInventory);
  const created = { ...revision, graph: original, version: 1 };
  const updated = { ...revision, graph: strictGraph };
  const f = service(created, updated, { ...updated, graph: original });
  await expect(api.save({ name: created.name, graph: original, expectedVersion: 0 }, "new", signal)).resolves.toEqual(created);
  const payload = { templateId: created.templateId, name: created.name, graph: strictGraph, expectedVersion: 1 };
  await expect(api.save(payload, "update", signal)).resolves.toEqual(updated);
  await expect(api.save(payload, "conflict", signal)).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(3);
});

it("binds the inventory gate to the chosen runs and clears the frozen proof on reset", async () => {
  const waitingFlow = { ...armed, graph: strictGraph, steps: waiting(strictGraph) };
  const blocked = inventoryBatch(null);
  const reset = { ...waitingFlow, version: blocked.version + 1 };
  service(waitingFlow, blocked, blocked, { ...blocked, version: reset.version }, reset);
  const read = (change?: Parameters<typeof releaseFlow>[4], current?: Parameters<typeof releaseFlow>[5]) =>
    releaseFlow(installedRoutes, project.id, "subject", new AbortController().signal, change, current);
  const current = await read();
  await expect(read({ action: "START", expectedVersion: current.version,
    inputs: armed.candidates.map(c => ({ pipelineId: c.pipelineId, runId: "unrelated" })) }, current)).rejects.toThrow();
  const frozen = await read();
  const command = { action: "RESET" as const, expectedVersion: frozen.version };
  await expect(read(command, frozen)).rejects.toThrow();
  const next = await read(command, frozen);
  expect(next.state).toBe("ARMED");
  expect(next.inventoryCheck).toBeUndefined();
  expect(next.graph).toEqual(strictGraph);
});

it("does not accept changed inventory evidence in a review or change policy when repinning team tasks", async () => {
  const original = inventoryBatch(1, requireInventory);
  const approved = { ...original, version: 4, state: "APPROVED", approvedBy: "decider" };
  const withTeam = inventoryGraph(withTasks);
  const changed = inventoryGraph(pinnedUpdate.graph);
  const update = { ...pinnedUpdate, graph: changed, steps: waiting(changed) };
  const f = service(original, { ...approved, inventoryCheck: inventoryResults(requireInventory, 2) },
    { ...update, graph: inventoryGraph(pinnedUpdate.graph, requireInventory) }, update);
  const read = (change?: Parameters<typeof releaseFlow>[4], current?: Parameters<typeof releaseFlow>[5]) =>
    releaseFlow(installedRoutes, project.id, "subject", new AbortController().signal, change, current);
  const saved = await read();
  await expect(read({ action: "APPROVE", digest, reason: "checked", expectedVersion: saved.version }, saved)).rejects.toThrow();
  const before = { ...taskFlow, state: "ARMED" as const, graph: withTeam, candidates: [], steps: [] };
  await expect(read(repin, before)).rejects.toThrow();
  const response = await read(repin, before);
  expect(response).toEqual(update);
  expect(response).not.toHaveProperty("template");
  expect(f).toHaveBeenCalledTimes(4);
});

it("keeps gate clicks local and reads only the selected frozen run, clearing it before the next selection", async () => {
  const f = service(batch, 403, 404);
  render(view());
  await stage("WAITING_APPROVAL");
  const step = (name: string) => document.querySelector<HTMLButtonElement>("[data-node-id=" + name + "]")!;
  fireEvent.click(step("review"));
  expect(document.querySelector("[data-selected-step=review]")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(step("verify1"));
  await waitFor(() => expect(document.querySelector("[data-workflow-pipeline=orders] [data-change-timing=denied]")).toBeTruthy());
  fireEvent.click(step("verify2"));
  expect(document.querySelector("[data-workflow-pipeline=orders]")).toBeNull();
  await waitFor(() => expect(document.querySelector("[data-workflow-pipeline=tax] [data-change-timing=missing]")).toBeTruthy());
  expect(f.mock.calls.slice(1).map(([url]) => url)).toEqual(batch.candidates.map(m =>
    installedRoutes.devops + "projects/shop/changes/" + m.runId + "?pipelineId=" + m.pipelineId));
  fireEvent.click(action("workflow-design"));
  expect(document.querySelector("[name=selected-node]")).toBeTruthy();
  expect(document.querySelector("[data-workflow]")).toBeNull();
});

it("supports requirement workflows before a release is armed and refuses a changed requirement", async () => {
  const scope = { tenantId: "store" };
  const entry = { id: "shipping", title: "Shipping", release: "June", updatedAt: "2026-06-01T00:00:00Z",
    plannedAt: "2026-06-01T03:00:00Z", version: 1, state: "DRAFT" };
  const f = service(empty, { scope, projectId: "shop", items: [entry] },
    { scope, projectId: "shop", ...entry, action: "SAVE", actor: "alex", owner: "alex", version: 2,
      design: "Design", criteria: "Test", risk: "LOW", changes: [] });
  render(view());
  await stage("EMPTY");
  fireEvent.click(action("development-run"));
  await waitFor(() => expect(document.querySelector("[name=workflow-requirement]")).toBeTruthy());
  expect(action("SAVE")).toBeNull();
  choose("workflow-requirement", "shipping");
  await waitFor(() => expect(document.querySelector("[role=alert]")).toBeTruthy());
  expect(f.mock.calls.slice(1).map(([url]) => url)).toEqual(["", "/shipping"].map(path =>
    installedRoutes.devops + "projects/shop/requirements" + path));
  expect(document.querySelector("[data-workflow-stage]")).toBeNull();
  fireEvent.click(action("workflow-design"));
  expect(action("SAVE")).toBeTruthy();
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
  fireEvent.click(action("workflow-design"));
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

it.each(["BUILT", "PUBLISHING"])("keeps a %s candidate out of joint releases and frozen batches", async (phase) => {
  const candidates = armed.candidates.map((c, index) => index ? c : { ...c, phase });
  const f = service({ ...armed, candidates }, { ...approval, candidates });
  render(view());
  await stage("ARMED");
  expect(screen.getByText(phase === "BUILT" ? /构建完成|Build complete/ : /发布中|Publishing/)).toBeTruthy();
  expect(action("START").disabled).toBe(true);
  await expect(releaseFlow(installedRoutes, "shop", "session", new AbortController().signal)).rejects.toThrow("INVALID_RELEASE_FLOW");
  expect(f).toHaveBeenCalledTimes(2);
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

const impactFlow = { ...batch, candidates: batch.candidates.map(c => ({
  ...c, component: "server", deploymentId: c.pipelineId + "-prod", resourceVersion: 8
})) };
const live = {
  tenantId: "store", applicationId: "shop-orders", deploymentId: "orders-prod", resourceVersion: 8, generation: 4,
  placementPolicyId: "placement-private", revisionId: "base", phase: "READY", health: "HEALTHY", desiredState: "RUNNING",
  observedAt: "2026-12-24T15:20:00.120Z", observedGeneration: 4, observedRevisionId: "base",
  components: [{ name: "server", replicas: 3, artifactDigest: "sha256:" + "c".repeat(64), configurationRevisionIds: ["limit-1"] }],
  digest: "sha256:" + "d".repeat(64)
};
const impactStatus = (status: string) => waitFor(() =>
  expect(document.querySelector("[data-release-impact]")?.getAttribute("data-impact-status")).toBe(status));
const readImpact = () => {
  fireEvent.click(document.querySelector("[data-pipeline-id=orders] summary")!);
  fireEvent.click(action("release-impact"));
};

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "rechecks a single exact target on demand through $hosting, drops old evidence on retry and never writes", async routes => {
    const f = service(impactFlow, impactFlow, live, impactFlow, 403, impactFlow, 503, 409, 403);
    render(<LocaleProvider><ReleaseComposer tenant="store" project={project} pipelines={pipelines}
      routes={routes} credential="subject" onBack={() => {}} salesClosed onExpired={expire} /></LocaleProvider>);
    await stage("WAITING_APPROVAL");
    expect(f).toHaveBeenCalledTimes(1);
    readImpact();
    await impactStatus("ready");
    const read = routes.devops + "projects/shop/release-flow";
    expect(f.mock.calls.map(c => c[0])).toEqual([read, read, routes.hosting + "deployments/orders-prod/release-impact"]);
    expect(document.querySelector('[data-impact-comparison="original"] [data-impact-health="HEALTHY"]')).toBeTruthy();
    expect(document.querySelector('[data-impact-scope="unknown"]')).toBeTruthy();
    expect(screen.getByRole("dialog").textContent).toContain("limit-1");
    expect(action("APPROVE").disabled).toBe(true);
    for (const status of ["denied", "unavailable", "changed"]) {
      fireEvent.click(action("refresh-impact"));
      expect(screen.getByRole("dialog").textContent).not.toContain("limit-1");
      await impactStatus(status);
      expect(document.querySelector("[data-impact-health]")).toBeNull();
      expect(screen.getByRole("dialog").textContent).not.toContain("private backend detail");
    }
    fireEvent.click(action("refresh-impact"));
    await waitFor(() => expect(document.querySelector("[data-release-impact], [data-pipeline-id]")).toBeNull());
    for (const [, init] of f.mock.calls) {
      expect(init).toMatchObject({ method: "GET", cache: "no-store", headers: { Authorization: "Bearer subject" } });
      expect(init.body).toBeUndefined();
    }
  });

it("never follows a substituted batch, a changed source or a different deployment", async () => {
  const other = { ...impactFlow, projectId: "foreign" };
  const f = service(impactFlow, { ...impactFlow, version: 4 }, { ...impactFlow, digest: live.digest },
    ...[{ repository: "team/other" }, { runId: "replacement" }, { deploymentId: "other" },
      { component: "db" }, { resourceVersion: 10 }].map(fields =>
      ({ ...impactFlow, candidates: [{ ...impactFlow.candidates[0], ...fields }, impactFlow.candidates[1]] })), other);
  render(view());
  await stage("WAITING_APPROVAL");
  readImpact();
  for (let i = 0; i < 7; i++) {
    await impactStatus("changed");
    fireEvent.click(action("refresh-impact"));
  }
  await impactStatus("unavailable");
  expect(f.mock.calls.every(([url]) => url.endsWith("/projects/shop/release-flow"))).toBe(true);
});

it("checks scope and evidence before displaying an observation and clears the dialog on session expiry", async () => {
  const bad = [{ tenantId: "other" }, { applicationId: "wrong" }, { deploymentId: "other" },
    { digest: "short" }, { observedAt: "2026-02-31T00:00:00Z" }, { components: [...live.components, ...live.components] },
    { components: [{ ...live.components[0], configurationRevisionIds: null }] }];
  service(impactFlow, ...bad.flatMap(fields => [impactFlow, { ...live, ...fields }]), impactFlow, 401);
  render(view());
  await stage("WAITING_APPROVAL");
  readImpact();
  for (let i = 0; i < bad.length; i++) {
    await impactStatus("unavailable");
    expect(screen.getByRole("dialog").textContent).not.toContain("limit-1");
    fireEvent.click(action("refresh-impact"));
  }
  await waitFor(() => expect(expire).toHaveBeenCalledWith("subject"));
  expect(document.querySelector("[data-impact-health], [data-pipeline-id]")).toBeNull();
});

const handoff = {
  sourceGeneration: 4, generation: 5, expectedResourceVersion: 8, observedResourceVersion: 11,
  previousRevisionId: "base", applicationRevisionId: "released", operationId: "operation-1"
};
const deployed = { ...live, generation: 5, resourceVersion: 11, revisionId: "released", observedGeneration: 5,
  observedRevisionId: "released", components: [{ ...live.components[0], artifactDigest: digest }] };
const reverted = { ...handoff, generation: 6, expectedResourceVersion: 11, observedResourceVersion: 15, applicationRevisionId: "base" };
it.each([
  ["DEPLOYED", handoff, deployed, "deployed", "HEALTHY"],
  ["DEPLOYED", handoff, { ...deployed, runtimeVerified: true, health: "UNKNOWN" }, "deployed", "UNKNOWN"],
  ["DEPLOYED", handoff, { ...deployed, runtimeVerified: false }, "deployed", "UNKNOWN"],
  ["DEPLOYED", handoff, { ...deployed, components: live.components }, "different", "HEALTHY"],
  ["DEPLOYED", handoff, { ...deployed, resourceVersion: 12 }, "different", "HEALTHY"],
  ["DEPLOYED", handoff, { ...deployed, observedGeneration: 0 }, "deployed", "UNKNOWN"],
  ["DEPLOYED", handoff, { ...deployed, observedRevisionId: "base" }, "deployed", "UNKNOWN"],
  ["DEPLOYED", undefined, { ...deployed, phase: "APPLYING" }, "unverified", "UNKNOWN"],
  ["DEPLOYING", undefined, live, "unverified", "HEALTHY"],
  ["DEPLOY_FAILED", handoff, { ...deployed, health: "UNHEALTHY" }, "unverified", "UNHEALTHY"],
  ["ROLLED_BACK", reverted, { ...live, generation: 6, resourceVersion: 15, observedGeneration: 6 }, "rolledBack", "HEALTHY"],
  ["ROLLED_BACK", reverted, { ...deployed, generation: 6, resourceVersion: 15 }, "different", "UNKNOWN"]
] as const)("compares %s with its own receipt independently of runtime health (%#)", async (phase, receipt, target, comparison, health) => {
  const state = { ...impactFlow, state: "SUCCEEDED", candidates: impactFlow.candidates.map(c =>
    c.pipelineId === "orders" ? { ...c, phase, handoff: receipt } : c) };
  service(state, state, target);
  render(view());
  await stage("SUCCEEDED");
  readImpact();
  await impactStatus("ready");
  expect(document.querySelector("[data-impact-comparison]")?.getAttribute("data-impact-comparison")).toBe(comparison);
  expect(document.querySelector("[data-impact-health]")?.getAttribute("data-impact-health")).toBe(health);
});

it("aborts confirmation on dismiss even if the old flow response arrives late", async () => {
  const f = service(impactFlow);
  let finish!: (response: Response) => void;
  f.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  render(view());
  await stage("WAITING_APPROVAL");
  readImpact();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /关闭发布影响|Close release impact/ }));
  expect(f.mock.calls[1]?.[1].signal.aborted).toBe(true);
  await act(async () => finish(Response.json(impactFlow)));
  expect(f).toHaveBeenCalledTimes(2);
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("loads the selected release without authorizing a write and never offers a decision on a different batch", async () => {
  const f = service(scheduled, schedule, plannedBatch);
  const { unmount } = render(view(false, "another", release));
  await stage("ARMED");
  fireEvent.click(action("START"));
  await waitFor(() => expect(document.querySelectorAll("[data-plan-requirement]")).toHaveLength(2));
  const field = document.querySelector<HTMLInputElement>('[name="plan-release"]')!;
  expect(field.value).toBe(release);
  expect(field.readOnly).toBe(true);
  unmount();
  render(view(false, "another", "other"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(3));
  await screen.findByText(/项目当前批次|The current project batch/i);
  expect(action("APPROVE")).toBeNull();
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});
