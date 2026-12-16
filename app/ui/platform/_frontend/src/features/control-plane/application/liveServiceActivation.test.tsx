import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ServiceDefinitionDirectory } from "../domain/serviceActivation";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { useLiveServiceActivation, useLiveServiceDefinitionDirectory } from "./liveServiceActivation";

const definition = {
  id: "postgresql",
  displayName: "PostgreSQL",
  description: "Managed PostgreSQL",
  revision: 1,
  contentDigest: `sha256:${"1".repeat(64)}`,
  activationPrerequisite: "PERMISSION_ONLY" as const,
  state: "AVAILABLE" as const
};

const activation = {
  service: { id: definition.id, revision: definition.revision, contentDigest: definition.contentDigest },
  resourceVersion: 1,
  activatedAt: "2026-10-12T11:00:00.123456Z"
};

function directory(available: boolean) {
  return {
    services: [definition],
    activationCapability: {
      action: "managedservice.service-activation.activate" as const,
      resource: { kind: "SERVICE_ACTIVATION" as const, id: "collection" as const },
      available,
      ...(available ? {} : { restrictionReason: "AUTHORITY_REQUIRED" as const })
    }
  };
}

function repository(changes: Partial<ControlPlaneRepository> = {}): ControlPlaneRepository {
  return {
    load: vi.fn(),
    getInstallation: vi.fn(),
    activateQuota: vi.fn(),
    createInstallation: vi.fn(),
    listServiceDefinitions: vi.fn().mockResolvedValue(directory(true)),
    getServiceActivation: vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND")),
    activateService: vi.fn().mockResolvedValue(activation),
    ...changes
  };
}

afterEach(cleanup);

describe("useLiveServiceDefinitionDirectory", () => {
  it("does not fetch while the directory is closed or synthesize facts without a source", () => {
    const source = vi.fn().mockResolvedValue(directory(true));
    const { result } = renderHook(() => useLiveServiceDefinitionDirectory(false, source));
    expect(source).not.toHaveBeenCalled();
    expect(result.current.directory).toBeNull();
    const missing = renderHook(() => useLiveServiceDefinitionDirectory(true));
    expect(missing.result.current.status).toBe("unavailable");
    expect(missing.result.current.directory).toBeNull();
  });

  it("hides the previous identity's entries immediately and discards its late response", async () => {
    let releaseOld!: (value: ServiceDefinitionDirectory) => void;
    let releaseNew!: (value: ServiceDefinitionDirectory) => void;
    const original = vi.fn().mockResolvedValueOnce(directory(true))
      .mockReturnValueOnce(new Promise<ServiceDefinitionDirectory>((resolve) => { releaseOld = resolve; }));
    const next = vi.fn().mockReturnValue(new Promise<ServiceDefinitionDirectory>((resolve) => { releaseNew = resolve; }));
    const { result, rerender } = renderHook(({ source }) => useLiveServiceDefinitionDirectory(true, source), { initialProps: { source: original } });
    await waitFor(() => expect(result.current.status).toBe("ready"));
    expect(result.current.directory?.services[0]?.id).toBe("postgresql");
    act(() => result.current.retry());
    await waitFor(() => expect(original).toHaveBeenCalledTimes(2));
    rerender({ source: next });
    expect(result.current.directory).toBeNull();
    expect(result.current.status).toBe("checking");
    await act(async () => { releaseOld(directory(true)); });
    expect(result.current.directory).toBeNull();
    await act(async () => { releaseNew({ ...directory(false), services: [] }); });
    expect(result.current.status).toBe("ready");
    expect(result.current.directory?.services).toEqual([]);
  });

  it("starts each reopening fresh and ignores an earlier opening that settles during the new read", async () => {
    let first!: (value: ServiceDefinitionDirectory) => void;
    let second!: (value: ServiceDefinitionDirectory) => void;
    const source = vi.fn()
      .mockResolvedValueOnce(directory(true))
      .mockReturnValueOnce(new Promise<ServiceDefinitionDirectory>(resolve => { first = resolve; }))
      .mockReturnValueOnce(new Promise<ServiceDefinitionDirectory>(resolve => { second = resolve; }));
    const { result, rerender } = renderHook(({ open }) => useLiveServiceDefinitionDirectory(open, source), { initialProps: { open: true } });
    await waitFor(() => expect(result.current.status).toBe("ready"));
    rerender({ open: false });
    expect(result.current.directory).toBeNull();
    rerender({ open: true });
    expect(result.current.status).toBe("checking");
    expect(result.current.directory).toBeNull();
    await waitFor(() => expect(source).toHaveBeenCalledTimes(2));
    rerender({ open: false });
    rerender({ open: true });
    await waitFor(() => expect(source).toHaveBeenCalledTimes(3));
    await act(async () => first(directory(true)));
    expect(result.current.status).toBe("checking");
    await act(async () => second({ ...directory(false), services: [] }));
    expect(result.current.status).toBe("ready");
    expect(result.current.directory?.services).toEqual([]);
  });

  it("keeps a rejected read closed until an explicit same-source retry succeeds", async () => {
    const source = vi.fn().mockRejectedValueOnce(new HttpProblem(403, "PERMISSION_DENIED")).mockResolvedValueOnce(directory(false));
    const { result } = renderHook(() => useLiveServiceDefinitionDirectory(true, source));
    await waitFor(() => expect(result.current.status).toBe("forbidden"));
    expect(result.current.directory).toBeNull();
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.status).toBe("ready"));
    expect(source).toHaveBeenCalledTimes(2);
    expect(result.current.directory).toEqual(directory(false));
  });
});

describe("useLiveServiceActivation", () => {
  it.each([
    ["matching activation", vi.fn().mockResolvedValue(activation), "enabled", true],
    ["missing activation", vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND")), "unavailable", false],
    ["independent resource permission", vi.fn().mockRejectedValue(new HttpProblem(403, "PERMISSION_DENIED")), "unobservable", true],
    ["different revision", vi.fn().mockResolvedValue({ ...activation, service: { ...activation.service, revision: 2 } }), "unavailable", false]
  ] as const)("keeps sales closed with %s", async (_, getServiceActivation, status, mayLoadWorkspace) => {
    const repo = repository({
      listServiceDefinitions: vi.fn().mockResolvedValue({ ...directory(true), services: [{ ...definition, state: "UNAVAILABLE" }] }),
      getServiceActivation
    });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));
    await waitFor(() => expect(getServiceActivation).toHaveBeenCalledWith("session-a", "postgresql"));
    await waitFor(() => expect(result.current.state.status).toBe(status));
    expect(result.current.access).toEqual({ canEnable: false, mayLoadWorkspace });
    await act(async () => { await result.current.enable(); });
    expect(repo.activateService).not.toHaveBeenCalled();
  });
  it("uses only the exact server capability and leaves a readable missing activation closed", async () => {
    const repo = repository({ listServiceDefinitions: vi.fn().mockResolvedValue(directory(false)) });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    expect(result.current.access).toEqual({ canEnable: false, mayLoadWorkspace: false });
    await act(async () => { await result.current.enable(); });
    expect(repo.activateService).not.toHaveBeenCalled();
  });

  it("admits an independent product-resource probe when activation read is forbidden", async () => {
    const repo = repository({
      listServiceDefinitions: vi.fn().mockResolvedValue(directory(false)),
      getServiceActivation: vi.fn().mockRejectedValue(new HttpProblem(403, "PERMISSION_DENIED"))
    });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("unobservable"));
    expect(result.current.access).toEqual({ canEnable: false, mayLoadWorkspace: true });
  });

  it("discards activation evidence and controls immediately when the effective credential changes", async () => {
    const repo = repository({
      listServiceDefinitions: vi.fn().mockResolvedValueOnce(directory(true)).mockReturnValueOnce(new Promise(() => {})),
      getServiceActivation: vi.fn().mockResolvedValue(activation)
    });
    const { result, rerender } = renderHook(({ credential }) => useLiveServiceActivation({
      accountId: "account-a", active: true, credential, repository: repo, serviceKey: "postgresql"
    }), { initialProps: { credential: "session-a" } });

    await waitFor(() => expect(result.current.state.status).toBe("enabled"));
    rerender({ credential: "role-session-a" });

    expect(result.current.state.status).toBe("checking");
    expect(result.current.definition).toBeNull();
    expect(result.current.access).toEqual({ canEnable: false, mayLoadWorkspace: false });
    await act(async () => { await result.current.enable(); });
    expect(repo.activateService).not.toHaveBeenCalled();
  });

  it("reconciles an unknown write and reuses the original idempotency key after a confirmed miss", async () => {
    const activateService = vi.fn()
      .mockRejectedValueOnce(new Error("connection closed"))
      .mockResolvedValueOnce(activation);
    const getServiceActivation = vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND"));
    const repo = repository({ activateService, getServiceActivation });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    await act(async () => { await result.current.enable(); });
    expect(result.current.state).toEqual({ status: "outcome-unknown", checking: false, recovery: "replay" });
    const originalKey = activateService.mock.calls[0]![2];
    expect(activateService).toHaveBeenCalledTimes(1);
    await act(async () => { await result.current.replay(); });
    expect(activateService.mock.calls[1]![2]).toBe(originalKey);
    expect(result.current.state.status).toBe("enabled");
    expect(result.current.access.mayLoadWorkspace).toBe(true);
  });

  it("keeps an indeterminate write unknown and lets inspection perform GET only", async () => {
    const activateService = vi.fn().mockRejectedValue(new Error("connection closed"));
    const getServiceActivation = vi.fn()
      .mockRejectedValueOnce(new HttpProblem(404, "NOT_FOUND"))
      .mockRejectedValueOnce(new HttpProblem(503, "UNAVAILABLE"))
      .mockResolvedValueOnce(activation);
    const repo = repository({ activateService, getServiceActivation });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    await act(async () => { await result.current.enable(); });
    expect(result.current.state).toEqual({ status: "outcome-unknown", checking: false, recovery: "inspect" });
    expect(activateService).toHaveBeenCalledTimes(1);
    expect(getServiceActivation).toHaveBeenCalledTimes(2);

    await act(async () => { await result.current.checkOutcome(); });
    expect(activateService).toHaveBeenCalledTimes(1);
    expect(getServiceActivation).toHaveBeenCalledTimes(3);
    expect(result.current.state.status).toBe("enabled");
  });

  it("does not turn a forbidden reconciliation read into an enabled workspace", async () => {
    const repo = repository({
      activateService: vi.fn().mockRejectedValue(new Error("connection closed")),
      getServiceActivation: vi.fn()
        .mockRejectedValueOnce(new HttpProblem(404, "NOT_FOUND"))
        .mockRejectedValueOnce(new HttpProblem(403, "PERMISSION_DENIED"))
    });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    await act(async () => { await result.current.enable(); });
    expect(result.current.state).toEqual({ status: "outcome-unknown", checking: false, recovery: "inspect" });
    expect(result.current.access.mayLoadWorkspace).toBe(false);
  });

  it("keeps mismatched activation evidence unknown instead of opening the workspace", async () => {
    const mismatched = { ...activation, service: { ...activation.service, revision: 2 } };
    const repo = repository({
      activateService: vi.fn().mockRejectedValue(new Error("connection closed")),
      getServiceActivation: vi.fn()
        .mockRejectedValueOnce(new HttpProblem(404, "NOT_FOUND"))
        .mockResolvedValueOnce(mismatched)
    });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    await act(async () => { await result.current.enable(); });
    expect(result.current.state).toEqual({ status: "outcome-unknown", checking: false, recovery: "inspect" });
    expect(result.current.access.mayLoadWorkspace).toBe(false);
  });

  it("discards a late unknown-result observation after the credential owner changes", async () => {
    let releaseOld!: (value: typeof activation) => void;
    const getServiceActivation = vi.fn()
      .mockRejectedValueOnce(new HttpProblem(404, "NOT_FOUND"))
      .mockReturnValueOnce(new Promise<typeof activation>((resolve) => { releaseOld = resolve; }))
      .mockRejectedValueOnce(new HttpProblem(404, "NOT_FOUND"));
    const repo = repository({
      activateService: vi.fn().mockRejectedValue(new Error("connection closed")),
      getServiceActivation
    });
    const { result, rerender } = renderHook(({ credential }) => useLiveServiceActivation({
      accountId: "account-a", active: true, credential, repository: repo, serviceKey: "postgresql"
    }), { initialProps: { credential: "session-a" } });

    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    act(() => { void result.current.enable(); });
    await waitFor(() => expect(getServiceActivation).toHaveBeenCalledTimes(2));

    rerender({ credential: "session-b" });
    await waitFor(() => expect(result.current.state.status).toBe("not-enabled"));
    await act(async () => { releaseOld(activation); });
    expect(result.current.state.status).toBe("not-enabled");
    expect(result.current.access.mayLoadWorkspace).toBe(false);
  });

  it("fails closed when the fixed LIVE repository methods are absent", async () => {
    const repo = repository({ listServiceDefinitions: undefined, getServiceActivation: undefined, activateService: undefined });
    const { result } = renderHook(() => useLiveServiceActivation({
      accountId: "account-a", active: true, credential: "session-a", repository: repo, serviceKey: "postgresql"
    }));
    await waitFor(() => expect(result.current.state.status).toBe("unavailable"));
    expect(result.current.access).toEqual({ canEnable: false, mayLoadWorkspace: false });
  });
});
