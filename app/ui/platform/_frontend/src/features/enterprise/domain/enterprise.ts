import type { Account, CreateAccountLifecycleCommand } from "@/features/auth/domain/accounts";
import { withinNewPasswordProductBounds } from "@/features/auth/domain/passwordEntry";

export type Enterprise = {
  id: string;
  displayName: string;
  accountLimit: number;
  accountCount: number;
  homeAccountId: string;
  administratorId: string;
  resourceVersion: number;
  createdAt: string;
  updatedAt: string;
};
export type EnterpriseDetail = { enterprise: Enterprise; accounts: Account[] };
export type Department = { id: string; displayName: string; parentId: string | null };
export type Member = {
  userId: string; loginName: string; displayName: string; status: Account["status"]; departmentId: string | null;
};
export type Organization = EnterpriseDetail & { accountId: string; departments: Department[]; members: Member[] };
export type InitialAccount = Omit<CreateAccountLifecycleCommand, "requestId">;
export type OpenEnterprise = {
  id: string; displayName: string; accountLimit: number; account: InitialAccount;
  administrator: { loginName: string; displayName: string; initialPassword: string };
};
export type DirectoryChange =
  | { operation: "add" | "edit"; department: Department }
  | { operation: "delete"; id: string }
  | { operation: "assign"; userId: string; departmentId: string | null };

export const validId = (value: string) => /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
export const validName = (value: string) => value.trim() === value && value.length > 0 &&
  new TextEncoder().encode(value).length <= 128 && !/\p{Cc}/u.test(value);
export const validLogin = (value: string) => /^[a-z][a-z0-9._-]{2,63}$/.test(value);
export const validPassword = (value: string) => withinNewPasswordProductBounds(value) && !/\p{Cc}/u.test(value);
export const validLimit = (value: number, used = 1) => Number.isSafeInteger(value) && value >= used && value <= 10000;

// Preorder keeps each subtree contiguous. A detached cycle (including self-parenting)
// cannot be reached from the roots. Do not silently present a partial directory.
export function departmentTree(departments: Department[]) {
  const children = new Map<string | null, Department[]>();
  const ids = new Set<string>();
  for (const department of departments) {
    if (ids.has(department.id)) throw new Error("DUPLICATE_DEPARTMENT");
    ids.add(department.id);
    const siblings = children.get(department.parentId) ?? [];
    siblings.push(department);
    children.set(department.parentId, siblings);
  }
  const ordered: { department: Department; depth: number }[] = [];
  const stack = (children.get(null) ?? []).map((department) => ({ department, depth: 0 })).reverse();
  while (stack.length) {
    const next = stack.pop()!;
    ordered.push(next);
    const nested = children.get(next.department.id) ?? [];
    for (let i = nested.length - 1; i >= 0; i--) stack.push({ department: nested[i]!, depth: next.depth + 1 });
  }
  if (ordered.length !== ids.size) throw new Error("INVALID_DEPARTMENT_PARENT");
  return ordered;
}

// Ascending from the leaves keeps each matching path without exposing unrelated siblings.
export function matchingDepartments(tree: ReturnType<typeof departmentTree>, query: string) {
  const term = query.trim().toLowerCase();
  if (!term) return null;
  const visible = new Set<string>();
  for (let i = tree.length - 1; i >= 0; i--) {
    const { id, displayName, parentId } = tree[i]!.department;
    if (!visible.has(id) && !id.toLowerCase().includes(term) && !displayName.toLowerCase().includes(term)) continue;
    visible.add(id);
    if (parentId) visible.add(parentId);
  }
  return visible;
}

export function subtree(tree: ReturnType<typeof departmentTree>, id: string) {
  const start = tree.findIndex((row) => row.department.id === id);
  const ids = new Set<string>();
  if (start >= 0) {
    ids.add(id);
    for (let i = start + 1; i < tree.length && tree[i]!.depth > tree[start]!.depth; i++) ids.add(tree[i]!.department.id);
  }
  return ids;
}

// Undo is another versioned directory command. IAM account and group
// mutations never enter this history.
export function inverseChange(value: Organization, change: DirectoryChange): DirectoryChange {
  switch (change.operation) {
    case "add": return { operation: "delete", id: change.department.id };
    case "assign": {
      const member = value.members.find(item => item.userId === change.userId);
      if (!member) throw new Error("MISSING_MEMBER");
      return { ...change, departmentId: member.departmentId };
    }
    case "edit":
    case "delete": {
      const id = change.operation === "delete" ? change.id : change.department.id;
      const department = value.departments.find(item => item.id === id);
      if (!department) throw new Error("MISSING_DEPARTMENT");
      return { operation: change.operation === "edit" ? "edit" : "add", department };
    }
  }
}
