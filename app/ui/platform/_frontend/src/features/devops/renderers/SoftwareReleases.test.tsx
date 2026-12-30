import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { installedRoutes } from "../repositories/delivery";
import { softwareReleasesClient, validTag, type SoftwareRelease } from "../repositories/softwareReleases";
import SoftwareReleases from "./SoftwareReleases";

const scope = { tenantId: "tenant" };
const project = { id: "checkout", name: "Checkout" };
const pipelines = ["freight", "tax"].map(id => ({ id, name: id, projectId: "checkout" }));
const root = "projects/checkout/pipelines/freight/releases";
const tag = "v1.2.0-RC.1";
const path = root + "/" + tag;
const inputDigest = "sha256:" + "a".repeat(64);
const manifestDigest = "sha256:" + "b".repeat(64);
const runId = "pipeline-run-" + "c".repeat(48);
const mergeCommit = "d".repeat(40);
const repository = "team/freight";
const asset = { artifactId: "artifact-" + "e".repeat(64), manifestDigest, mergeCommit, repository,
  pipelineId: "freight", runId, inputDigest };
const destination = { scope, projectId: project.id, pipelineId: "freight", revisionDigest: inputDigest, repository };
const timeline = { ...destination, checks: [], deliveries: [], flows: [], artifacts: [
  { id: asset.artifactId, manifestDigest, input: { destination, inputDigest, runId, mergeCommit } }
] };
const header = { scope, projectId: project.id, pipelineId: "freight" };
const fields = { tag, notes: "Free shipping\nOrders of ¥50 and up", title: "Free shipping", prerelease: true };
const draft: SoftwareRelease = { ...header, ...fields, ...asset, state: "DRAFT", inventoryStatus: "VERIFIED", version: 1,
  updatedAt: "2026-12-27T10:31:15.234Z", author: "primary", actor: "primary", actors: [{ id: "primary", username: "alice" }] };
const edited = { ...draft, version: 2, prerelease: false, notes: fields.notes + "\n<script>raw</script>" };
const published: SoftwareRelease = { ...edited, actor: "publisher", version: 3, state: "PUBLISHED",
  actors: [{ id: "publisher", username: "bob" }], updatedAt: "2026-12-28T10:45:15Z" };
const summary = ({ tag, title, prerelease, manifestDigest, updatedAt, state, version }: SoftwareRelease) =>
  ({ tag, title, prerelease, manifestDigest, updatedAt, state, version });
const page = { ...header, items: [summary(draft)] };
const empty = { ...header, items: [] };
const expire = vi.fn();
const onBack = vi.fn();
const onPipeline = vi.fn();
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });
const button = (action: string) => document.querySelector<HTMLButtonElement>('button[data-action="' + action + '"]')!;
const click = (action: string) => fireEvent.click(button(action));
const field = (key: string) => document.querySelector<HTMLInputElement>('[name="release-' + key + '"]')!;
const fill = (key: string, value: string) => fireEvent.change(field(key), { target: { value } });
const version = (v: number) => waitFor(() => expect(document.querySelector('[data-release-version="' + v + '"]')).toBeTruthy());
const confirm = () => fireEvent.click(document.querySelector('button[data-confirm="publish-release"]')!);
function replies(...values: (number | object)[]) {
  const request = vi.fn();
  for (const value of values) request.mockResolvedValueOnce(typeof value === "number"
    ? Response.json({ code: "DENIED", detail: "private diagnostics" }, { status: value }) : Response.json(value));
  vi.stubGlobal("fetch", request);
  return request;
}
const entry = (closed = false, routes: typeof installedRoutes = installedRoutes) => <LocaleProvider>
  <SoftwareReleases project={project} tenant={scope.tenantId} credential="session" routes={routes} salesClosed={closed}
    onBack={onBack} onExpired={expire} onPipeline={onPipeline} pipelines={[...pipelines,
      { id: "private", name: "Private", projectId: "elsewhere" }]} />
</LocaleProvider>;

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "selects an OCI artifact then drafts, edits and confirms only the release via $devops", async routes => {
    const request = replies(empty, timeline, draft, edited, published);
    render(entry(false, routes));
    await screen.findByText(/暂无发行版/);
    expect(request).toHaveBeenCalledTimes(1);
    click("new-release");
    await waitFor(() => expect(button("select-release-asset")).toBeTruthy());
    click("select-release-asset");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.querySelector("input[name=manifestDigest]")).toBeNull();
    const user = userEvent.setup();
    button("cancel-release").focus();
    await user.tab();
    expect(document.activeElement).toBe(button("save-release"));
    await user.tab({ shift: true });
    expect(document.activeElement).toBe(button("cancel-release"));
    fill("tag", "a..b"); fill("title", fields.title); fill("notes", fields.notes);
    fireEvent.click(field("prerelease"));
    click("save-release");
    expect(request).toHaveBeenCalledTimes(2);
    expect(document.activeElement).toBe(field("tag"));
    fill("tag", tag);
    click("save-release");
    await version(1);
    expect(document.activeElement).toBe(document.querySelector("[data-software-releases]"));
    expect(screen.getByText("alice")).toBeTruthy();
    click("edit-release");
    expect(field("tag").readOnly).toBe(true);
    fill("notes", edited.notes);
    fireEvent.click(field("prerelease"));
    click("save-release");
    await version(2);
    click("publish-release");
    const dialog = screen.getByRole("dialog");
    for (const value of [tag, repository, asset.mergeCommit, manifestDigest, project.id, "freight"]) {
      expect(dialog.textContent).toContain(value);
    }
    fireEvent.click(screen.getByLabelText("取消"));
    expect(request).toHaveBeenCalledTimes(4);
    click("publish-release");
    confirm();
    await version(3);
    expect(screen.getByText("bob")).toBeTruthy();
    expect(screen.getByText(/<script>raw/)).toBeTruthy();
    expect(document.querySelector("article script")).toBeNull();
    expect(button("publish-release")).toBeNull();
    expect(button("edit-release")).toBeNull();
    expect(screen.queryByText(/未部署|已上线/)).toBeNull();
    expect(request.mock.calls.map(([url]) => url)).toEqual(
      [root, "pipelines/freight/delivery?view=workbench", path, path, path].map(url => routes.devops + url));
    const writes = request.mock.calls.slice(2).map(([, init]) => init);
    const save = { action: "SAVE", expectedVersion: 0, title: fields.title, notes: fields.notes,
      prerelease: true, runId, inputDigest, manifestDigest };
    expect(writes.map(init => JSON.parse(init.body))).toEqual([save,
      { ...save, expectedVersion: 1, prerelease: false, notes: edited.notes },
      { action: "PUBLISH", expectedVersion: 2, manifestDigest }]);
    expect(new Set(writes.map(init => init.headers["Idempotency-Key"])).size).toBe(3);
    for (const init of writes) expect(init).toMatchObject({ method: "POST", headers: {
      "Idempotency-Key": expect.stringMatching(/^console-[a-f0-9]{32}$/), Authorization: "Bearer session" } });
  });

it("locks the release header only for the current list or record read", async () => {
  const f = replies(page, page, draft, edited);
  render(entry());
  await screen.findByText(fields.title);
  const directory = button("refresh-releases");
  fireEvent.click(directory);
  expect(directory.disabled).toBe(true);
  fireEvent.click(directory);
  await waitFor(() => expect(directory.disabled).toBe(false));
  click("open-release");
  await version(1);
  const record = button("reload-release");
  fireEvent.click(record);
  expect(record.disabled).toBe(true);
  expect(record.getAttribute("aria-busy")).toBe("true");
  fireEvent.click(record);
  await version(2);
  expect(button("reload-release")).toBe(record);
  expect(record.disabled).toBe(false);
  expect(f).toHaveBeenCalledTimes(4);
});

it("keeps cursor pages case-sensitive and clears the previous list on switching pipeline", async () => {
  const after = tag + "." + "0".repeat(64);
  const f = replies({ ...page, nextAfter: after }, { ...page, items: [summary(published)] },
    { ...published, inventoryStatus: "MISSING" }, page, { ...empty, pipelineId: "tax" });
  render(entry(true));
  expect(screen.queryByRole("option", { name: "Private" })).toBeNull();
  await screen.findByText(fields.title);
  expect(button("new-release")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  await screen.findByText("已发布");
  expect(f.mock.calls[1]?.[0]).toBe(installedRoutes.devops + root + "?after=" + after);
  click("open-release");
  await version(3);
  expect(screen.getByText("未采集")).toBeTruthy();
  expect(button("release-supply-chain")).toBeTruthy();
  click("back");
  await screen.findByText(fields.title);
  fill("pipeline", "tax");
  expect(screen.queryByText(fields.title)).toBeNull();
  await screen.findByText(/暂无发行版/);
  expect(f.mock.calls[4]?.[0]).toBe(installedRoutes.devops + root.replace("freight", "tax"));
  expect(onPipeline).toHaveBeenCalledWith("tax");
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

async function openDraft() {
  render(entry());
  await screen.findByText(fields.title);
  click("open-release");
  await version(1);
}

it.each([401, 403, 503, 404])("removes prior details, actors and controls on a failed read (%i)", async status => {
  const f = replies(page, draft, status);
  await openDraft();
  click("reload-release");
  await screen.findByText(status === 503 ? /暂时无法核实发行/ : status === 404 ? /未找到记录/ : /无法确认当前发行权限/);
  expect(screen.queryByText(fields.title)).toBeNull();
  expect(screen.queryByText("alice")).toBeNull();
  expect(screen.queryByText(/private diagnostics/)).toBeNull();
  expect(button("publish-release")).toBeNull();
  expect(document.querySelector("[data-release-asset]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  expect(expire).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
});

it("never resubmits a stale publish and requires a fresh confirmation on the changed draft", async () => {
  const f = replies(page, draft, 409, edited, published);
  await openDraft();
  click("publish-release"); confirm();
  await screen.findByText(/标签已存在/);
  expect(button("publish-release")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  click("reload-release");
  await version(2);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  click("publish-release"); confirm();
  await version(3);
  const first = f.mock.calls[2]?.[1];
  const second = f.mock.calls[4]?.[1];
  expect(first.headers["Idempotency-Key"]).not.toBe(second.headers["Idempotency-Key"]);
  expect(JSON.parse(second.body).expectedVersion).toBe(2);
});

it("uses one intent key after losing the publish response and never claims success for another revision", async () => {
  const f = replies(page, edited);
  f.mockRejectedValueOnce(new TypeError("network")).mockResolvedValueOnce(Response.json({ ...published, version: 4 }));
  render(entry());
  await screen.findByText(fields.title);
  click("open-release");
  await version(2);
  click("publish-release"); confirm();
  await screen.findByText(/提交结果尚未确认/);
  click("publish-release"); confirm();
  await screen.findByText(/标签已存在/);
  expect(f.mock.calls[2]?.[1].headers["Idempotency-Key"]).toBe(f.mock.calls[3]?.[1].headers["Idempotency-Key"]);
  expect(screen.queryByText("已发布")).toBeNull();
});

it("does not retain an old release after losing publishing permission", async () => {
  replies(page, draft, 403);
  await openDraft();
  click("publish-release"); confirm();
  await screen.findByText(/无法确认当前发行权限/);
  expect(screen.queryByText("alice")).toBeNull();
  expect(document.querySelector("dialog[open], [data-release-asset], [data-release-tag]")).toBeNull();
  expect(button("new-release")).toBeNull();
});

it.each([404, 503])("clears stale notes on a rejected write without misreporting missing or unavailable as denial (%i)", async status => {
  const f = replies(page, draft, status, published);
  await openDraft();
  click("publish-release"); confirm();
  await screen.findByText(status === 404 ? /未找到记录/ : /暂时无法核实发行/);
  expect(screen.queryByText("alice")).toBeNull();
  expect(screen.queryByText(/无法确认当前发行权限/)).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  click("reload-release");
  await version(3);
  expect(f.mock.calls[3]?.[1].method).toBe("GET");
});

function changeWithArtifact(digest: string) {
  return { ...header, inputDigest, repositoryBindingId: "freight-binding",
    flow: { runId, changeNumber: 2, headCommit: mergeCommit, revisionDigest: inputDigest, checkState: "SUCCEEDED",
      startedAt: published.updatedAt, updatedAt: published.updatedAt,
      stages: ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"].map(key => ({ key,
        state: key === "DEPLOY" || key === "ROLLBACK" ? "SKIPPED" : "SUCCEEDED" })),
      history: ["BUILDING", "PUBLISHING", "PUBLISHED"].map((phase, i) =>
        ({ version: i + 1, phase, attempt: 1, observedAt: published.updatedAt })) },
    delivery: { phase: "PUBLISHED", attempt: 1, version: 3, observedAt: published.updatedAt,
      candidate: { runId, inputDigest, headCommit: mergeCommit, changeNumber: 2, mergeCommit, revisionDigest: inputDigest },
      artifact: { ...timeline.artifacts[0], manifestDigest: digest, input: {
        ...timeline.artifacts[0]!.input, sourceDigest: inputDigest, toolchain: inputDigest } } } };
}

it("verifies the pinned artifact on demand without requesting hosting access", async () => {
  const f = replies(page, published, changeWithArtifact(manifestDigest), {
    ...header, ...asset, sourceDigest: inputDigest, toolchain: inputDigest, signerDigest: inputDigest,
    revisionDigest: inputDigest, checkState: "SUCCEEDED", recordedAt: published.updatedAt,
    inventoryStatus: "VERIFIED", sbomDigest: inputDigest,
    inventory: { binaryDigest: inputDigest, goVersion: "go1.26.0", module: "example.org/freight", modules: [] }
  });
  render(entry());
  await screen.findByText(fields.title);
  click("open-release"); await version(3);
  expect(f).toHaveBeenCalledTimes(2);
  click("release-supply-chain");
  await waitFor(() => expect(button("download-sbom")).toBeTruthy());
  expect(f.mock.calls[3]?.[0]).toBe(installedRoutes.devops + "projects/checkout/changes/" + runId + "/supply-chain?pipelineId=freight");
  expect(f).toHaveBeenCalledTimes(4);
});

it("refuses a swapped digest before reading supply chain evidence", async () => {
  const f = replies(page, published, changeWithArtifact(inputDigest));
  render(entry());
  await screen.findByText(fields.title);
  click("open-release"); await version(3);
  expect(f).toHaveBeenCalledTimes(2);
  click("release-supply-chain");
  await screen.findByText(/制品与发行版记录不一致/);
  expect(f.mock.calls[2]?.[0]).toBe(installedRoutes.devops + "projects/checkout/changes/" + runId + "?pipelineId=freight");
  expect(f).toHaveBeenCalledTimes(3);
  expect(document.querySelector("[data-supply-chain]")).toBeNull();
});

it("prevents publishing from a prompt opened before sales closed", async () => {
  const f = replies(page, draft);
  const screenView = render(entry());
  await screen.findByText(fields.title);
  click("open-release");
  await version(1);
  click("publish-release");
  screenView.rerender(entry(true));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(button("publish-release")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("pins the pipeline, tag, immutable release source and publisher identity", async () => {
  expect(validTag("A".repeat(64))).toBe(true);
  for (const value of ["", ".v", "x..y", "X.", "0/v", "v1%", "v👀", "A".repeat(65)]) expect(validTag(value)).toBe(false);
  const client = softwareReleasesClient("tenant", "checkout", "freight", "caller", installedRoutes);
  const signal = new AbortController().signal;
  const malformed = [{ scope: { tenantId: "other" } }, { projectId: "other" }, { pipelineId: "tax" }, { tag: tag.toLowerCase() },
    { manifestDigest: "sha256:not-a-digest" }, { artifactId: "invalid" }, { runId: "abc" }, { inputDigest: "secret" },
    { mergeCommit: "a".repeat(64) }, { repository: "team/../other" }, { version: 0 }, { inventoryStatus: "SAFE" },
    { updatedAt: "2027-02-30T11:00:00Z" }, { title: " x" }, { notes: "x".repeat(1501) }, { prerelease: 1 },
    { state: "DEPLOYED" }, { actors: [{ id: "someone", username: "alice" }] }, { actors: [draft.actors![0], draft.actors![0]] }];
  const f = replies(...malformed.map(change => ({ ...draft, ...change })), { ...page, items: [summary(draft), summary(draft)] },
    { ...empty, items: Array(21).fill(summary(draft)) }, { ...page, nextAfter: "unsafe" }, { ...edited, manifestDigest: inputDigest });
  await expect(client.get("..", signal)).rejects.toThrow();
  await expect(client.list("other?x", signal)).rejects.toThrow();
  await expect(client.submit({ action: "SAVE", draft, source: { ...asset, manifestDigest: inputDigest }, fields }, "key", signal)).rejects.toThrow();
  await expect(client.submit({ action: "SAVE", draft, source: asset, fields: { ...fields, tag: "other" } }, "key", signal)).rejects.toThrow();
  await expect(client.submit({ action: "PUBLISH", draft: published }, "key", signal)).rejects.toThrow();
  expect(f).not.toHaveBeenCalled();
  for (let i = 0; i < malformed.length; i++) await expect(client.get(tag, signal)).rejects.toThrow();
  for (let i = 0; i < 3; i++) await expect(client.list(undefined, signal)).rejects.toThrow();
  await expect(client.submit({ action: "SAVE", source: asset, draft, fields: edited }, "key", signal)).rejects.toMatchObject({ status: 409 });
});
