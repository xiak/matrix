import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import PipelineConsole from "./PipelineConsole";

const expire = vi.fn();
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useExpireEffectiveCredential: () => expire }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const digest = "sha256:" + "a".repeat(64);
const commit = "2".repeat(40);
const runId = "pipeline-run-" + "b".repeat(48);
const observedAt = "2026-12-20T01:02:03Z";
const destination = { scope: { tenantId: "tenant" }, projectId: "sales", pipelineId: "orders", repository: "team/orders", revisionDigest: digest };
const candidate = { runId, headCommit: "e".repeat(40), mergeCommit: commit, changeNumber: 23, revisionDigest: digest };
const artifact = { id: "artifact-" + "e".repeat(64), input: { runId, destination, mergeCommit: commit }, manifestDigest: digest };
const state = {
  pipelineId: "orders", projectId: "sales", revisionDigest: digest, enrollment: { destination },
  checks: [{ runId, state: "SUCCEEDED", headCommit: candidate.headCommit, changeNumber: 23, updatedAt: observedAt }],
  deliveries: [{ candidate, phase: "PUBLISHED", attempt: 2, observedAt, artifact }], artifacts: [artifact]
};
const view = (id = "tenant") => <LocaleProvider><PipelineConsole tenant={id} credential="browser" /></LocaleProvider>;
function load(id = "orders") {
  fireEvent.change(screen.getByRole("textbox"), { target: { value: id } });
  fireEvent.click(screen.getByRole("button", { name: /查看|刷新|View|Refresh/ }));
}

it("correlates the MR with the immutable artifact and renders log output as text", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(Response.json({
    runId, afterSequence: 0, nextSequence: 1, hasMore: false, truncated: false,
    chunks: [{ sequence: 1, content: "<b>private output</b>" }]
  }));
  vi.stubGlobal("fetch", fetcher);
  const page = render(view());
  expect(fetcher).not.toHaveBeenCalled();
  load();
  await screen.findByText(artifact.id);
  expect(fetcher.mock.calls[0]?.[0]).toBe("/api/platform/devops/v1/pipelines/orders/delivery");
  expect(screen.getAllByText("MR #23")).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: /日志|Logs/ }));
  await screen.findByText("<b>private output</b>");
  expect(fetcher.mock.calls[1]?.[0]).toContain(runId + "/logs?afterSequence=0");
  page.rerender(view("other"));
  expect(screen.queryByText(artifact.id)).toBeNull();
  expect(screen.queryByText("<b>private output</b>")).toBeNull();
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
  await screen.findByText(artifact.id);
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText(artifact.id)).toBeNull();
  load();
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(screen.queryByText("native provider diagnostic")).toBeNull();
});

it("shows the observed rollback and removes it if the revision no longer matches", async () => {
  const target = { applicationId: "quotes", deploymentId: "store", component: "web", generation: 1, resourceVersion: 2 };
  const reply = (revision: string) => Response.json({ ...state, enrollment: { destination, target }, deliveries: [{
    ...state.deliveries[0], phase: "ROLLED_BACK", handoff: { generation: 3, sourceGeneration: 1, expectedResourceVersion: 4,
      observedResourceVersion: 6, operationId: "restore-23", previousRevisionId: "revision-1", applicationRevisionId: revision }
  }] });
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(reply("revision-1")).mockResolvedValueOnce(reply("revision-2")));
  render(view());
  load();
  await screen.findByText("restore-23");
  expect(screen.getByText("quotes / store / web")).toBeTruthy();
  expect(screen.getByText("revision-1")).toBeTruthy();
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText("restore-23")).toBeNull();
});

it("ignores a delayed reply after switching the pipeline", async () => {
  let finish!: (value: Response) => void;
  const pending = new Promise<Response>((resolve) => { finish = resolve; });
  vi.stubGlobal("fetch", vi.fn().mockReturnValueOnce(pending).mockResolvedValueOnce(Response.json({
    projectId: "shipping", pipelineId: "dispatch", revisionDigest: "", checks: [], deliveries: [], artifacts: []
  })));
  render(view());
  load();
  load("dispatch");
  await screen.findByText("shipping / dispatch");
  finish(Response.json(state));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(screen.getByText("shipping / dispatch")).toBeTruthy();
  expect(screen.queryByText(artifact.id)).toBeNull();
});
