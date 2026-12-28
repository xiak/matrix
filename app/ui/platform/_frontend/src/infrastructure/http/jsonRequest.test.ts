import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpProblem, requestJSON, requestPlatform, subscribePlatformInvalidation } from "./jsonRequest";

afterEach(() => vi.restoreAllMocks());

describe("requestJSON", () => {
  it("invalidates saved directories on denied prechecks but preserves them for read-only outcomes", async () => {
    const clear = vi.fn();
    const stop = subscribePlatformInvalidation(clear);
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    try {
      for (const prefix of ["/api/devops/v1/", "/api/platform/devops/v1/"]) {
        for (const check of ["plan-check", "verification-plan"].map(name => prefix + "projects/shop:checkout/" + name)) {
          clear.mockClear();
          for (const status of [200, 400, 503]) {
            fetcher.mockResolvedValueOnce(new Response(null, { status }));
            await requestPlatform(check, { method: "POST" });
          }
          expect(clear).not.toHaveBeenCalled();
          for (const status of [401, 403]) {
            fetcher.mockResolvedValueOnce(new Response(null, { status }));
            await requestPlatform(check, { method: "POST" });
          }
          expect(clear).toHaveBeenCalledTimes(2);
          fetcher.mockResolvedValueOnce(new Response("{}"));
          await requestPlatform(prefix + "projects/shop:checkout/plan-policy", { method: "POST" });
          expect(clear).toHaveBeenCalledTimes(3);
        }
      }
    } finally { stop(); vi.unstubAllGlobals(); }
  });

  it("invalidates on a command, an uncertain delivery or a denied read, without treating background reads as writes", async () => {
    const clear = vi.fn();
    const stop = subscribePlatformInvalidation(clear);
    const fetcher = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetcher);
    try {
      const post = { method: "POST" };
      await requestPlatform("/api/iam/v1/users");
      await requestPlatform("/api/audit/v1/records:query", post);
      await requestPlatform("/api/iam/v1/auth/notifications:watch", post);
      await requestPlatform("/api/iam/v1/auth/sessions/current:touch", post);
      fetcher.mockResolvedValueOnce(new Response(null, { status: 403 }));
      await requestPlatform("/api/audit/v1/records:query", post);
      expect(clear).not.toHaveBeenCalled();
      await requestPlatform("/api/iam/v1/groups", post);
      expect(clear).toHaveBeenCalledTimes(1);
      expect(clear.mock.calls[0]).toEqual([]);
      fetcher.mockRejectedValueOnce(new Error("offline"));
      await expect(requestPlatform("/api/iam/v1/groups/team", { method: "DELETE" })).rejects.toThrow("offline");
      expect(clear).toHaveBeenCalledTimes(2);
      for (const status of [401, 403]) {
        fetcher.mockResolvedValueOnce(new Response(null, { status }));
        await requestPlatform("/api/iam/v1/groups");
      }
      expect(clear).toHaveBeenCalledTimes(4);
      stop();
      await requestPlatform("/api/iam/v1/groups", post);
      expect(clear).toHaveBeenCalledTimes(4);
    } finally { stop(); vi.unstubAllGlobals(); }
  });

  it.each(["s", "r"])("binds a browser %s reference to same-origin cookies without a bearer", async (kind) => {
    const reference = `mxb1.${kind}.${"a".repeat(64)}`;
    const fetcher = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetcher);
    await requestPlatform("/api/iam/v1/auth/me", {
      headers: new Headers({ authorization: `Bearer ${reference}` }), credentials: "include"
    });
    const [path, init] = fetcher.mock.calls[0]!;
    expect(path).toBe("/api/iam/v1/auth/me");
    expect(init.credentials).toBe("same-origin");
    const headers = new Headers(init.headers);
    expect(headers.get("Authorization")).toBe(`MatrixSession ${reference}`);
    expect(headers.get("Matrix-Browser-Transport")).toBe("cookie");
  });

  it("rejects a malformed browser reference before sending a request", () => {
    const fetcher = vi.fn(); vi.stubGlobal("fetch", fetcher);
    expect(() => requestPlatform("/api/iam/v1/auth/me", { headers: { Authorization: "Bearer mxb1.s.invalid" } }))
      .toThrow("INVALID_BROWSER_SESSION");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("retains only a validated problem request ID for safe diagnostics", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      status: 403,
      code: "iam.authorization.forbidden",
      detail: "private policy evaluation details",
      requestId: "request-safe-diagnostic"
    }), { status: 403, headers: { "Content-Type": "application/json" } })));

    const failure = await requestJSON("/api/iam/v1/example").catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(HttpProblem);
    expect(failure).toMatchObject({ status: 403, code: "iam.authorization.forbidden", requestId: "request-safe-diagnostic" });
    expect(failure).not.toHaveProperty("detail");
  });

  it.each(["", " request-with-spaces ", "x".repeat(129)])("drops an unsafe problem request ID: %s", async (requestId) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      code: "iam.authorization.forbidden",
      requestId
    }), { status: 403, headers: { "Content-Type": "application/json" } })));

    const failure = await requestJSON("/api/iam/v1/example").catch((error: unknown) => error);

    expect(failure).toMatchObject({ status: 403, code: "iam.authorization.forbidden", requestId: null });
  });

  it("replaces an unbounded response code without discarding a valid request ID", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      code: "iam.authorization.denied\nAuthorization: Bearer private-upstream-secret",
      requestId: "request-safe-diagnostic"
    }), { status: 403, headers: { "Content-Type": "application/json" } })));

    const failure = await requestJSON("/api/iam/v1/example").catch((error: unknown) => error);

    expect(failure).toMatchObject({ status: 403, code: "PLATFORM_REQUEST_REJECTED", requestId: "request-safe-diagnostic" });
    expect(String(failure)).not.toContain("private-upstream-secret");
  });
});
