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
