import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { ApplicationCenter } from "./ApplicationCenter";

vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useEffectiveCredential: () => "session" }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const design = {
  project: "shop", system: "sales", environment: "development", region: "local-primary", revision: 1,
  nodes: [{ key: "orders", owner: "sales", version: "v1", source: "CUSTOMER", purpose: "orders" }],
  links: [{ kind: "BINDS", from: "cache", to: "orders", input: "cache" }]
};
const binding = { id: "consumer-a", target: { unit: "orders", input: "cache" }, resource: "cache-id",
  bindingVersion: 2, state: "ACTIVE", sealed: "private-envelope" };
const live = { account: "a", instances: {}, deployments: {} };
const data = { observedAt: "2026-12-17T01:00:00Z", environments: [
  { design, live, bindings: [binding] },
  { design: { ...design, environment: "production" }, live, bindings: [] }
] };
const page = (account: string) => <LocaleProvider><ApplicationCenter account={account} /></LocaleProvider>;
function load() {
  fireEvent.change(screen.getByLabelText(/项目标识|Project ID/), { target: { value: "shop" } });
  fireEvent.change(screen.getByLabelText(/业务系统标识|System ID/), { target: { value: "sales" } });
  fireEvent.click(screen.getByRole("button", { name: /查看与刷新|Load or refresh/ }));
}

it("shows both environments and clears all projected fields on account change", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Response.json(data)));
  const view = render(page("a"));
  load();
  await screen.findByText("development");
  expect(screen.getByText("production")).not.toBeNull();
  expect(screen.queryByText("private-envelope")).toBeNull();
  view.rerender(page("b"));
  expect(screen.queryByText("development")).toBeNull();
  load();
  await screen.findByText(/操作未确认|Operation unconfirmed/);
  expect(screen.queryByText("production")).toBeNull();
});

it("requires confirmation and releases only the selected binding with its observed version", async () => {
  const api = vi.fn<(path: string, init: RequestInit) => Promise<Response>>(async () => Response.json(data));
  vi.stubGlobal("fetch", api);
  render(page("a"));
  load();
  fireEvent.click(await screen.findByRole("button", { name: /^(解绑|Unbind)$/ }));
  expect(api).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: /确认解绑|Confirm unbinding/ }));
  await waitFor(() => expect(api).toHaveBeenCalledTimes(3));
  expect(api.mock.calls[1]?.[0]).toMatch(/\/releases$/);
  expect(JSON.parse(String(api.mock.calls[1]?.[1].body))).toEqual({ project: "shop", system: "sales", id: binding.id, expectedVersion: 2 });
  expect(api.mock.calls.some(([path]) => path.endsWith("/termination"))).toBe(false);
});

it("separates review from release and discards approval after edits and refreshes", async () => {
  const artifact = "sha256:" + "a".repeat(64);
  const unit = { ...design.nodes[0], hosting: { application: "shop", deployment: "orders-deploy" } };
  const changes = [{ unit: "orders", revision: "rev-2", version: "v2", artifact }];
  const api = vi.fn(async (path: string, init: RequestInit) => {
    if (path.endsWith("/rollouts/preview")) {
      expect(JSON.parse(String(init.body)).changes).toEqual(changes);
      return Response.json({ state: "PREVIEW", digest: artifact, regression: ["orders", "ledger"],
        steps: [{ ...changes[0], batch: 1, apply: {}, restore: {} }] });
    }
    return Response.json({ ...data, environments: [{ design: { ...design, nodes: [unit] }, live, bindings: [] }] });
  });
  vi.stubGlobal("fetch", api);
  render(page("a")); load();
  fireEvent.click(await screen.findByText(/仅填写|Fill in only/));
  const version = screen.getByLabelText(/接口版本|Interface version/);
  fireEvent.change(version, { target: { value: "v2" } });
  fireEvent.change(screen.getByLabelText(/目标应用修订|Target revision/), { target: { value: "rev-2" } });
  fireEvent.change(screen.getByLabelText(/SHA-256/), { target: { value: artifact } });
  fireEvent.click(screen.getByRole("button", { name: /检查发布影响|Review release impact/ }));
  await screen.findByText(/orders, ledger/);
  const approve = /确认按批次发布|Approve and deploy/;
  expect(screen.getByRole("button", { name: approve })).not.toBeNull();
  fireEvent.change(version, { target: { value: "v3" } });
  expect(screen.queryByRole("button", { name: approve })).toBeNull();
  expect(api).toHaveBeenCalledTimes(2);

  fireEvent.change(version, { target: { value: "v2" } });
  fireEvent.click(screen.getByRole("button", { name: /检查发布影响|Review release impact/ }));
  await screen.findByRole("button", { name: approve });
  fireEvent.click(screen.getByRole("button", { name: /查看与刷新|Load or refresh/ }));
  await waitFor(() => expect(screen.queryByRole("button", { name: approve })).toBeNull());
  expect((screen.getByLabelText(/接口版本|Interface version/) as HTMLInputElement).value).toBe("v2");
  expect(api.mock.calls.some(([path]) => path.endsWith("/rollouts"))).toBe(false);
});

it("requires renewed confirmation before restoring a refreshed rollout", async () => {
  const unit = { ...design.nodes[0], hosting: { application: "shop", deployment: "orders-deploy" } };
  const rollout = { id: "deploy-1", version: 2, state: "FAILED", steps: [], regression: ["orders"] };
  const api = vi.fn(async () => Response.json({
    ...data, environments: [{ design: { ...design, nodes: [unit] }, live, bindings: [], rollout }]
  }));
  vi.stubGlobal("fetch", api);
  render(page("a"));
  load();
  const recover = /回滚到发布前代际|Restore previous generations/;
  const approve = /确认逆序恢复|Confirm reverse rollback/;
  fireEvent.click(await screen.findByRole("button", { name: recover }));
  expect(screen.getByRole("button", { name: approve })).not.toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /查看与刷新|Load or refresh/ }));
  await waitFor(() => expect(screen.queryByRole("button", { name: approve })).toBeNull());
  expect(screen.getByRole("button", { name: recover })).not.toBeNull();
  expect(api).toHaveBeenCalledTimes(2);
});

const sha = (char: string) => "sha256:" + char.repeat(64);
const proposed = { unit: "orders", revision: "rev-2", version: "v2", artifact: sha("a") };
const source = {
  ...design, nodes: [
    { ...design.nodes[0], hosting: { application: "shop", deployment: "orders-deploy", revision: "rev-1", generation: 3 } },
    { ...design.nodes[0], key: "cache", source: "REUSE" },
    { ...design.nodes[0], key: "ledger" }
  ],
  links: [...design.links, { from: "orders", to: "ledger", kind: "CALLS" }]
};
const snapshot = {
  account: "a", project: design.project, system: design.system, environment: design.environment,
  region: design.region, revision: 1, digest: sha("d"), previewDigest: sha("b"), observedAt: data.observedAt,
  deploy: ["orders"], regression: ["ledger"], observe: ["cache"], unknown: ["ledger"],
  bindings: [{ node: "cache", unit: "orders", input: "cache", resource: binding.resource, bindingVersion: 2, version: 5 }],
  targets: [{ unit: "orders", application: "shop", deployment: "orders-deploy", revision: "rev-1", generation: 3,
    resourceVersion: 6, phase: "READY", health: "HEALTHY", observedAt: data.observedAt, digest: sha("c") }]
};
const impactButton = () => document.querySelector<HTMLButtonElement>('[data-action="rollout-impact"]')!;
const previewButton = () => screen.getByRole("button", { name: /检查发布影响|Review release impact/ });

async function inspect(...responses: (object | number)[]) {
  const api = vi.fn<(path: string, init: RequestInit) => Promise<Response>>(async path => {
    if (path.endsWith("/rollouts/preview")) return Response.json({ state: "PREVIEW", digest: sha("b"),
      regression: ["orders", "ledger"], steps: [{ ...proposed, previousRevision: "rev-1", generation: 3,
        deployment: "orders-deploy", batch: 1, apply: {}, restore: {} }] });
    if (path.endsWith("/rollouts/impact")) {
      const value = responses.shift();
      return typeof value === "number" ? Response.json({ detail: "sensitive" }, { status: value }) : Response.json(value);
    }
    return Response.json({ ...data, environments: [{ design: source, live,
      bindings: [{ ...binding, node: "cache", version: 5 }] }] });
  });
  vi.stubGlobal("fetch", api);
  const app = render(page("a")); load();
  fireEvent.click(await screen.findByText(/仅填写|Fill in only/));
  fireEvent.change(screen.getByLabelText(/接口版本|Interface version/), { target: { value: proposed.version } });
  fireEvent.change(screen.getByLabelText(/目标应用修订|Target revision/), { target: { value: proposed.revision } });
  fireEvent.change(screen.getByLabelText(/SHA-256/), { target: { value: proposed.artifact } });
  expect(impactButton()).toBeNull();
  fireEvent.click(previewButton());
  await waitFor(() => expect(impactButton()).toBeTruthy());
  expect(api).toHaveBeenCalledTimes(2);
  return { app, api };
}

it("inspects the reviewed proposal only on demand, keeps unknowns in scope, and never submits a rollout", async () => {
  const { app, api } = await inspect(snapshot, snapshot);
  fireEvent.click(impactButton());
  const dialog = await screen.findByRole("dialog");
  const [path, init] = api.mock.calls[2]!;
  expect(path).toBe("/api/managed-services/v1/application-center/rollouts/impact");
  expect(init).toMatchObject({ method: "POST", cache: "no-store", headers: { Authorization: "Bearer session" } });
  expect(new Headers(init.headers).has("Idempotency-Key")).toBe(false);
  expect(JSON.parse(String(init.body))).toEqual({ proposal: { project: "shop", system: "sales", environment: "development",
    revision: 1, changes: [proposed] }, digest: snapshot.previewDigest });
  for (const group of ["deploy", "regression", "observe", "unknown"] as const) {
    expect(dialog.querySelector("[data-impact-group=" + group + "]")?.textContent).toContain(snapshot[group][0]!);
  }
  expect(dialog.querySelector("[data-impact-group=deploy]")?.textContent).not.toContain("ledger");
  expect(dialog.textContent).toContain(binding.resource);
  expect(dialog.textContent).not.toContain("private-envelope");
  expect(dialog.querySelectorAll("button")).toHaveLength(1);
  fireEvent.click(dialog.querySelector("button")!);
  expect(screen.queryByRole("dialog")).toBeNull();
  fireEvent.click(impactButton());
  await screen.findByRole("dialog");
  app.rerender(page("b"));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(api).toHaveBeenCalledTimes(4);
});

it("requires a new preview after conflicts, missing observations or non-matching impact evidence", async () => {
  const cases = [409, 503, ...[
    { account: "b" }, { environment: "prod" }, { revision: 2 }, { previewDigest: sha("c") },
    { deploy: ["ledger"] }, { regression: [] }, { observe: ["orders"] }, { observe: [] }, { unknown: ["outside"] },
    { unknown: [] }, { targets: [{ ...snapshot.targets[0], phase: "STOPPED" }] },
    { targets: [] }, { targets: [...snapshot.targets, ...snapshot.targets] },
    { targets: [{ ...snapshot.targets[0], application: "foreign" }] },
    { targets: [{ ...snapshot.targets[0], health: "UNKNOWN" }] },
    { bindings: [{ ...snapshot.bindings[0], bindingVersion: 4 }] }, { bindings: null }
  ].map(patch => ({ ...snapshot, ...patch }))];
  const { api } = await inspect(snapshot, ...cases, 403);
  fireEvent.click(impactButton());
  fireEvent.click((await screen.findByRole("dialog")).querySelector("button")!);
  for (const value of cases) {
    fireEvent.click(impactButton());
    await waitFor(() => expect(document.querySelector("[data-rollout-impact]")?.getAttribute("data-rollout-impact"))
      .toBe(value === 409 ? "changed" : "unavailable"));
    expect(document.body.textContent).not.toContain(sha("d"));
    expect(screen.queryByRole("button", { name: /确认按批次发布|Approve and deploy/ })).toBeNull();
    fireEvent.click(previewButton());
    await waitFor(() => expect(impactButton()).toBeTruthy());
  }
  fireEvent.click(impactButton());
  await waitFor(() => expect(screen.queryByText("development")).toBeNull());
  expect(document.body.textContent).not.toContain("sensitive");
  expect(api.mock.calls.some(([url]) => url.endsWith("/rollouts"))).toBe(false);
});
