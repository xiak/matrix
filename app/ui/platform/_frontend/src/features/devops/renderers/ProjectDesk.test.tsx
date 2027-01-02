import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { installedRoutes } from "../repositories/delivery";
import { projectActions as actions, projectWorkspace } from "../repositories/provisioning";
import ProjectDesk from "./ProjectDesk";

const props = {
  project: { id: "shop", name: "Shop" }, subjectId: "member", tenant: "tenant", credential: "test",
  routes: installedRoutes, backLabel: "Back", salesClosed: false, hosting: true, matrixLogin: "member",
  onBack: vi.fn(), onExpired: vi.fn(), open: vi.fn()
};
const scope = { tenantId: props.tenant };
const grant = { scope, projectId: "shop", viewerId: "member", actions: [actions.IntegrationTest] };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

it.each([
  { actions: [], roles: [] },
  { actions: [actions.RequirementRead, actions.IntegrationTest], roles: ["product"] },
  { actions: [actions.RequirementRead, actions.RequirementReview], roles: ["testing", "product"] },
  { actions: [actions.ReleaseExecute, actions.DistributionRead], roles: ["release", "distribution"] },
  { actions: [actions.RiskRead, actions.RiskReview], roles: ["response"] }
])("shows the current viewer's independent duties for $roles", async row => {
  const read = vi.fn(async (path: string) => {
    if (path.endsWith("/workspace")) return Response.json({ ...grant, actions: row.actions });
    if (path.endsWith("/requirements")) return Response.json({ scope, projectId: "shop", items: [] });
    if (path.endsWith("?view=overview")) return Response.json({ scope, projectId: "shop", ownerId: "member",
      ...(row.roles.includes("testing") ? { pendingTests: 2, work: {
        todo: 0, developing: 0, inReview: 0, merged: 0, passed: 0, canPlan: false, items: [] } } : {}) });
    throw new Error(path);
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><ProjectDesk {...props} page="project-desk" /></LocaleProvider>);
  await screen.findByRole("button", { name: /我的项目权限|My project access/i });
  await waitFor(() => expect(Array.from(document.querySelectorAll<HTMLElement>("[data-duty]"), el => el.dataset.duty)).toEqual(row.roles));
  expect(screen.queryByText("member")).toBeNull();
  expect(document.querySelector("[data-granted], [data-overview], [data-action=open-work]")).toBeNull();
  if (!row.roles.includes("product")) expect(read).toHaveBeenCalledTimes(1);
  if (row.roles.includes("testing")) {
    fireEvent.click(document.querySelector("[data-duty=testing] button")!);
    expect(props.open).toHaveBeenCalledWith("test-management");
  }
});

it.each([{ projectId: "peer" }, { viewerId: "peer" }, { scope: { tenantId: "peer" } },
  { actions: ["devops.run.read"] }, { actions: [actions.RiskReview, actions.RiskReview] }])("rejects unrelated or ambiguous rights %o", async mismatch => {
  vi.stubGlobal("fetch", async () => Response.json({ ...grant, ...mismatch }));
  await expect(projectWorkspace(installedRoutes, "tenant", "test", "member", "shop", new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});

it("drops decisions before a refresh, expires the session and ignores late success after switching project", async () => {
  let resolve!: (response: Response) => void;
  const delayed = new Promise<Response>(send => { resolve = send; });
  const read = vi.fn().mockResolvedValueOnce(Response.json(grant)).mockReturnValueOnce(delayed).mockResolvedValueOnce(new Response(null, { status: 401 }));
  vi.stubGlobal("fetch", read);
  const view = render(<LocaleProvider><ProjectDesk {...props} page="project-access" /></LocaleProvider>);
  await waitFor(() => expect(document.querySelectorAll("[data-granted=true]")).toHaveLength(1));
  expect(document.querySelectorAll("[data-granted=false]")).toHaveLength(Object.keys(actions).length - 1);
  fireEvent.click(document.querySelector("[data-refresh]")!);
  expect(document.querySelector("[data-duty]")).toBeNull();
  await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
  view.rerender(<LocaleProvider><ProjectDesk {...props} project={{ id: "two", name: "Two" }} page="project-access" /></LocaleProvider>);
  await waitFor(() => expect(props.onExpired).toHaveBeenCalledTimes(1));
  resolve(Response.json(grant));
  await delayed;
  expect(document.querySelector("[data-duty]")).toBeNull();
  expect(read.mock.calls[1]![1].signal.aborted).toBe(true);
});

it("uses the authorized project source list and reads only the selected pool", async () => {
  const read = vi.fn(async (path: string) => {
    if (path.endsWith("/projects/shop/source-connections")) return Response.json({
      scope, projectId: "shop", items: [{ id: "primary", provider: "GIT", name: "my-connection" }]
    });
    if (path.endsWith("/source-connections/primary/executors")) return Response.json([]);
    throw new Error("unexpected request");
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><ProjectDesk {...props} page="executors" /></LocaleProvider>);
  await screen.findByText("my-connection");
  expect(read).toHaveBeenCalledTimes(1);
  fireEvent.click(document.querySelector("li button")!);
  await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
  await screen.findByText(/此代码源尚无执行器|No executors/);
});
