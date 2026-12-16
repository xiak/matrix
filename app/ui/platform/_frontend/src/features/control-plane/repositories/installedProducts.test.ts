import { afterEach, describe, expect, it, vi } from "vitest";
import { controlPlaneInventory } from "./installedProducts";

const empty = {
  apiVersion: "installation.matrix.xiak.com/v1", kind: "InstalledProductList",
  releaseId: "matrix-v0.1.0-0123456789ab", releaseVersion: "v0.1.0", products: [],
  observedAt: "2026-09-07T03:04:05.000000Z"
};

function reply(body: unknown, status = 200) {
  const fetch = vi.fn(async () => Response.json(body, { status }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

describe("control-plane service discovery", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it.each(["s", "r"])("binds the %s session to its HTTP-only cookie with no tenant override", async (kind) => {
    const fetch = reply(empty);
    const reference = `mxb1.${kind}.${"a".repeat(64)}`;
    const { signal } = new AbortController();
    expect(await controlPlaneInventory(reference, signal)).toBe("empty");
    expect(fetch).toHaveBeenCalledWith("/api/platform/v1/installed-products", {
      cache: "no-store", credentials: "same-origin", signal,
      headers: { Accept: "application/json", Authorization: "MatrixSession " + reference, "Matrix-Browser-Transport": "cookie" }
    });
  });

  it("shows an independently admitted service without accepting a module or URL", async () => {
    const entry = { id: "redis", version: "v1.3.0", salesClosed: true };
    const list = () => controlPlaneInventory("token", new AbortController().signal);
    reply({ ...empty, services: [entry] });
    expect(await list()).toEqual([entry]);
    for (const services of [[entry, entry], [{ ...entry, id: "../iam" }], [{ ...entry, href: "https://example.test" }], [null]]) {
      reply({ ...empty, services });
      expect(await list()).toBe("unavailable");
    }
  });

  it.each([
    { products: null }, { products: undefined }, { products: [{ id: "IAM" }] },
    { products: [{ id: "APPLICATION_PAAS" }] }, { observedAt: "stale" }, { kind: "Other" }
  ])("rejects unbound or incompatible inventories %j", async (change) => {
    reply({ ...empty, ...change });
    expect(await controlPlaneInventory("token", new AbortController().signal)).toBe("unavailable");
  });

  it.each([[401, "expired"], [403, "denied"], [503, "unavailable"]] as const)("distinguishes HTTP %d from absence", async (status, state) => {
    reply({}, status);
    expect(await controlPlaneInventory("token", new AbortController().signal)).toBe(state);
  });
});
