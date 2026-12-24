import { afterEach, describe, expect, it, vi } from "vitest";
import { inverseChange } from "../domain/enterprise";
import { accountEnterprise, addTenant, changeLimit, changeOrganization, getEnterprise, listEnterprises, openEnterprise, readOrganization } from "./httpEnterprise";

const createdAt = "2026-11-01T12:00:00Z";
const enterprise = { id: "acme", displayName: "Acme", accountCount: 1, accountLimit: 3, administratorId: "director",
  homeAccountId: "east", resourceVersion: 5, createdAt, updatedAt: createdAt };
const account = { apiVersion: "iam.matrix.xiak.com/v1", kind: "Account", id: "east", displayName: "Acme East", status: "ACTIVE",
  rootIdentity: { loginName: "owner", principalId: "root" }, loginAlias: null, resourceVersion: 1, createdAt, updatedAt: createdAt };
const detail = { enterprise, accounts: [account] };
const department = { id: "dev", displayName: "R&D", parentId: null };
const member = { userId: "alex", loginName: "alex", displayName: "Alex", departmentId: "dev", status: "ACTIVE" };
const directory = { ...detail, accountId: "east", departments: [department], members: [member] };
const opening = { id: "east", displayName: "Acme East", rootLoginName: "owner", rootDisplayName: "Owner", initialPassword: "test-tenant-initial" };
const credential = "mxb1.s." + "a".repeat(64);

function reply(...values: unknown[]) {
  const fetcher = vi.fn(async () => new Response(JSON.stringify(values.shift())));
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}

afterEach(() => vi.unstubAllGlobals());

describe("enterprise HTTP contracts", () => {
  it("provisions both identities in one cookie-bound command and never projects secrets", async () => {
    const fetcher = reply(detail);
    const draft = { id: "acme", displayName: "Acme", accountLimit: 3, account: opening,
      administrator: { loginName: "director", displayName: "Director", initialPassword: "test-director-initial" } };
    const result = await openEnterprise(credential, draft, "req");
    expect(fetcher).toHaveBeenCalledExactlyOnceWith("/api/iam/v1/enterprises", expect.objectContaining({
      method: "POST", credentials: "same-origin", cache: "no-store", body: JSON.stringify({ ...draft, requestId: "req" }),
      headers: expect.objectContaining({ Authorization: "MatrixSession " + credential, "Matrix-Browser-Transport": "cookie" })
    }));
    expect(JSON.stringify(result)).not.toContain("initialPassword");
  });

  it("distinguishes unassigned tenants from read failures and validates ownership and quotas", async () => {
    reply({ enterprise: null }, {}, { items: [{ ...enterprise, accountCount: 4 }] }, detail, { ...detail, accounts: [] });
    expect(await accountEnterprise(credential, "east")).toBeNull();
    await expect(accountEnterprise(credential, "east")).rejects.toThrow();
    await expect(listEnterprises(credential)).rejects.toThrow();
    await expect(getEnterprise(credential, "another")).rejects.toThrow();
    await expect(getEnterprise(credential, "acme")).rejects.toThrow();
  });

  it("binds tenant creation and quota changes to the observed enterprise revision", async () => {
    const fetcher = reply({ ...detail, enterprise: { ...enterprise, accountLimit: 5, resourceVersion: 6 } }, detail);
    await changeLimit(credential, enterprise, 5, "req-1");
    expect(fetcher).toHaveBeenCalledWith("/api/iam/v1/enterprises/acme/limit", expect.objectContaining({
      body: JSON.stringify({ accountLimit: 5, resourceVersion: 5, requestId: "req-1" })
    }));
    await expect(addTenant(credential, enterprise, { ...opening, id: "west" }, "req-2")).rejects.toThrow();
  });

  it("rejects a foreign administrator, wrong tenant, root membership and dangling assignments", async () => {
    reply(directory, directory, { ...directory, members: [{ ...member, userId: "root" }] }, { ...directory, departments: [] });
    for (const [accountId, actorId] of [["east", "other"], ["west", "director"], ["east", "director"], ["east", "director"]] as const)
      await expect(readOrganization(credential, accountId, actorId)).rejects.toThrow();
  });

  it("moves a member without issuing a group or policy grant", async () => {
    const fetcher = reply(directory, { ...directory, enterprise: { ...enterprise, resourceVersion: 6 }, members: [{ ...member, departmentId: null }] });
    const current = await readOrganization(credential, "east", "director");
    const updated = await changeOrganization(credential, current, { operation: "assign", userId: "alex", departmentId: null }, "req");
    expect(updated.members[0]?.departmentId).toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher).toHaveBeenLastCalledWith("/api/iam/v1/enterprise/members/alex", expect.objectContaining({
      body: JSON.stringify({ resourceVersion: 5, requestId: "req", departmentId: null })
    }));
  });

  it("undoes a reassignment through the current revision and rejects a receipt with the wrong effect", async () => {
    const moved = { ...directory, enterprise: { ...enterprise, resourceVersion: 6 }, members: [{ ...member, departmentId: null }] };
    const fetcher = reply(directory, moved, { ...moved, enterprise: { ...enterprise, resourceVersion: 7 } });
    const original = await readOrganization(credential, "east", "director");
    const action = { operation: "assign", userId: "alex", departmentId: null } as const;
    const result = await changeOrganization(credential, original, action, "move");
    await expect(changeOrganization(credential, result, inverseChange(original, action), "undo")).rejects.toThrow("INVALID_ENTERPRISE_RESPONSE");
    expect(fetcher).toHaveBeenLastCalledWith("/api/iam/v1/enterprise/members/alex", expect.objectContaining({
      body: JSON.stringify({ resourceVersion: 6, requestId: "undo", departmentId: "dev" })
    }));
  });

  it("restores the original parent and name without trusting a newer but unrelated receipt", async () => {
    reply(directory, { ...directory, enterprise: { ...enterprise, resourceVersion: 6 } });
    const current = await readOrganization(credential, "east", "director");
    const move = { operation: "edit", department: { ...department, displayName: "Platform" } } as const;
    expect(inverseChange(current, move)).toEqual({ operation: "edit", department });
    expect(inverseChange(current, { operation: "delete", id: "dev" })).toEqual({ operation: "add", department });
    expect(inverseChange(current, { operation: "add", department })).toEqual({ operation: "delete", id: "dev" });
    await expect(changeOrganization(credential, current, move, "edit")).rejects.toThrow("INVALID_ENTERPRISE_RESPONSE");
  });
});
