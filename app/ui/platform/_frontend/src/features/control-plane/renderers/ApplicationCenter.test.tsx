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

it("separates review from release and discards approval after a selection changes", async () => {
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
});
