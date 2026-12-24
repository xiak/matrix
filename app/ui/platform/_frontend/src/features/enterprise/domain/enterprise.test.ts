import { describe, expect, it } from "vitest";
import { departmentTree, matchingDepartments, subtree, validId, validLimit, validLogin, validName, validPassword } from "./enterprise";

describe("enterprise directory invariants", () => {
  const engineering = { id: "dev", parentId: null, displayName: "研发" };
  const products = { id: "product", parentId: null, displayName: "产品" };
  const platform = { id: "platform", parentId: "dev", displayName: "平台" };
  const storage = { id: "storage", parentId: "platform", displayName: "存储" };

  it("keeps a subtree together even if children arrive before parents", () => {
    const tree = departmentTree([storage, engineering, products, platform]);
    expect(tree.map(({ department, depth }) => [department.id, depth])).toEqual([
      ["dev", 0], ["platform", 1], ["storage", 2], ["product", 0]
    ]);
    expect([...subtree(tree, "dev")]).toEqual(["dev", "platform", "storage"]);
    expect([...subtree(tree, "platform")]).toEqual(["platform", "storage"]);
    expect(subtree(tree, "gone").size).toBe(0);
  });

  it("filters by name or ID and preserves exactly the matching paths", () => {
    const tree = departmentTree([storage, engineering, products, platform]);
    expect(matchingDepartments(tree, "存储")).toEqual(new Set(["dev", "platform", "storage"]));
    expect(matchingDepartments(tree, "  PLAT ")).toEqual(new Set(["dev", "platform"]));
    expect(matchingDepartments(tree, "missing")).toEqual(new Set());
    expect(matchingDepartments(tree, " ")).toBeNull();
  });

  it("refuses duplicates, orphan departments and detached cycles", () => {
    expect(() => departmentTree([engineering, engineering])).toThrow();
    expect(() => departmentTree([storage])).toThrow();
    expect(() => departmentTree([products, platform, { ...engineering, parentId: "platform" }])).toThrow();
  });

  it("never treats tenant capacity as an entitlement or allows negative remaining capacity", () => {
    expect(validLimit(0)).toBe(false);
    expect(validLimit(1, 2)).toBe(false);
    expect(validLimit(3.5)).toBe(false);
    expect(validLimit(10000, 10000)).toBe(true);
    expect(validLimit(10001)).toBe(false);
  });

  it("uses IAM login names, immutable identifiers and UTF-8 bounds", () => {
    expect(validId("org:East-03")).toBe(true);
    expect(validId("../accounts")).toBe(false);
    expect(validLogin("emma")).toBe(true);
    expect(validLogin("emma@acme")).toBe(false);
    expect(validName("企".repeat(43))).toBe(false);
    expect(validPassword("🔑".repeat(14))).toBe(false);
    expect(validPassword("🔑".repeat(15))).toBe(true);
    expect(validPassword("a".repeat(16) + "\n")).toBe(false);
  });
});
