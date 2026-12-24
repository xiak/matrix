import { parseAccount } from "@/features/auth/repositories/httpIamRepository";
import { requestJSON } from "@/infrastructure/http/jsonRequest";
import {
  departmentTree, validId, validLimit, validName, validLogin, type Department, type DirectoryChange,
  type Enterprise, type EnterpriseDetail, type InitialAccount, type Member, type OpenEnterprise, type Organization
} from "../domain/enterprise";

function check(condition: unknown): asserts condition {
  if (!condition) throw new Error("INVALID_ENTERPRISE_RESPONSE");
}

function identifier(value: string) {
  check(typeof value === "string" && validId(value));
  return value;
}

function parseEnterprise(value: Enterprise): Enterprise {
  check(value && typeof value.displayName === "string" && validName(value.displayName) &&
    Number.isSafeInteger(value.accountCount) && value.accountCount >= 1 && validLimit(value.accountLimit, value.accountCount) &&
    Number.isSafeInteger(value.resourceVersion) && value.resourceVersion > 0 &&
    typeof value.createdAt === "string" && typeof value.updatedAt === "string" &&
    Date.parse(value.updatedAt) >= Date.parse(value.createdAt));
  return { id: identifier(value.id), displayName: value.displayName, accountLimit: value.accountLimit,
    accountCount: value.accountCount, homeAccountId: identifier(value.homeAccountId),
    administratorId: identifier(value.administratorId), resourceVersion: value.resourceVersion,
    createdAt: value.createdAt, updatedAt: value.updatedAt };
}

function detail(value: EnterpriseDetail, expectedId?: string): EnterpriseDetail {
  const enterprise = parseEnterprise(value.enterprise);
  check((expectedId === undefined || enterprise.id === expectedId) && Array.isArray(value.accounts));
  const accounts = value.accounts.map(parseAccount);
  const ids = new Set(accounts.map(item => identifier(item.id)));
  check(ids.has(enterprise.homeAccountId) && ids.size === accounts.length && ids.size === enterprise.accountCount);
  check(accounts.every(item => item.rootIdentity.principalId !== enterprise.administratorId));
  return { enterprise, accounts };
}

function organization(value: Organization, accountId: string, actorId: string): Organization {
  const { enterprise, accounts } = detail(value);
  check(value.accountId === accountId && enterprise.homeAccountId === accountId && enterprise.administratorId === actorId &&
    Array.isArray(value.departments) && Array.isArray(value.members));
  const departments = value.departments.map(({ id, displayName, parentId }: Department) => {
    check(typeof displayName === "string" && validName(displayName));
    return { id: identifier(id), displayName, parentId: parentId === null ? null : identifier(parentId) };
  });
  const ids = new Set(departmentTree(departments).map(({ department }) => department.id));
  const users = new Set(accounts.map(({ rootIdentity }) => rootIdentity.principalId));
  const members = value.members.map(({ userId, loginName, displayName, status, departmentId }: Member) => {
    check(!users.has(userId) && (departmentId === null || ids.has(departmentId)) &&
      typeof loginName === "string" && validLogin(loginName) && typeof displayName === "string" && validName(displayName) &&
      (status === "ACTIVE" || status === "DISABLED"));
    users.add(identifier(userId));
    return { userId, loginName, displayName, status, departmentId };
  });
  return { enterprise, accounts, accountId, departments, members };
}

function call<T>(credential: string, path: string, command?: object) {
  const headers = { Authorization: "Bearer " + credential };
  return requestJSON<T>("/api/iam/v1/" + path, command ? {
    method: "POST", headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(command)
  } : { headers });
}

const single = (id: string) => "enterprises/" + encodeURIComponent(identifier(id));

export async function listEnterprises(credential: string) {
  const { items } = await call<{ items: Enterprise[] }>(credential, "enterprises");
  check(Array.isArray(items));
  const enterprises = items.map(parseEnterprise);
  check(new Set(enterprises.map(item => item.id)).size === enterprises.length);
  return enterprises;
}

export async function getEnterprise(credential: string, id: string) {
  return detail(await call<EnterpriseDetail>(credential, single(id)), id);
}

export async function accountEnterprise(credential: string, id: string) {
  const result = await call<{ enterprise: Enterprise | null }>(credential, "accounts/" + encodeURIComponent(identifier(id)) + "/enterprise");
  return result.enterprise === null ? null : parseEnterprise(result.enterprise);
}

export async function openEnterprise(credential: string, draft: OpenEnterprise, requestId: string) {
  const value = detail(await call<EnterpriseDetail>(credential, "enterprises", { ...draft, requestId }), draft.id);
  check(value.enterprise.homeAccountId === draft.account.id && value.enterprise.accountLimit === draft.accountLimit &&
    value.accounts.some(item => item.id === draft.account.id && item.rootIdentity.loginName === draft.account.rootLoginName));
  return value;
}

export async function addTenant(credential: string, enterprise: Enterprise, account: InitialAccount, requestId: string) {
  const value = detail(await call<EnterpriseDetail>(credential, single(enterprise.id) + "/accounts",
    { account, resourceVersion: enterprise.resourceVersion, requestId }), enterprise.id);
  check(value.enterprise.resourceVersion > enterprise.resourceVersion &&
    value.accounts.some(item => item.id === account.id && item.rootIdentity.loginName === account.rootLoginName));
  return value;
}

export async function changeLimit(credential: string, enterprise: Enterprise, accountLimit: number, requestId: string) {
  const value = detail(await call<EnterpriseDetail>(credential, single(enterprise.id) + "/limit",
    { accountLimit, resourceVersion: enterprise.resourceVersion, requestId }), enterprise.id);
  check(value.enterprise.resourceVersion > enterprise.resourceVersion && value.enterprise.accountLimit === accountLimit);
  return value;
}

export async function readOrganization(credential: string, accountId: string, actorId: string) {
  return organization(await call<Organization>(credential, "enterprise"), accountId, actorId);
}

export async function changeOrganization(credential: string, current: Organization, change: DirectoryChange, requestId: string) {
  const { enterprise } = current;
  const version = { resourceVersion: enterprise.resourceVersion, requestId };
  const path = "enterprise/departments";
  let response: Organization;
  switch (change.operation) {
    case "assign":
      response = await call(credential, "enterprise/members/" + encodeURIComponent(identifier(change.userId)),
        { ...version, departmentId: change.departmentId });
      break;
    case "delete":
      response = await call(credential, path + "/" + encodeURIComponent(identifier(change.id)) + "/delete", version);
      break;
    case "add":
      response = await call(credential, path, { ...version, ...change.department });
      break;
    case "edit": {
      const { id, displayName, parentId } = change.department;
      response = await call(credential, path + "/" + encodeURIComponent(identifier(id)), { ...version, displayName, parentId });
    }
  }
  const value = organization(response, current.accountId, enterprise.administratorId);
  check(value.enterprise.id === enterprise.id && value.enterprise.resourceVersion > enterprise.resourceVersion);
  if (change.operation === "assign") {
    check(value.members.find(member => member.userId === change.userId)?.departmentId === change.departmentId);
  } else if (change.operation === "delete") {
    check(!value.departments.some(department => department.id === change.id));
  } else {
    const result = value.departments.find(department => department.id === change.department.id);
    check(result?.displayName === change.department.displayName && result.parentId === change.department.parentId);
  }
  return value;
}
