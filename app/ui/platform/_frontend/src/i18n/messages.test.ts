import { describe, expect, it } from "vitest";
import { createTranslator } from "next-intl";
import { policyActions, policyConditionKeys, policyServices } from "@/features/auth/domain/previewAuthorizationCatalog";
import en from "./messages/en.json";
import zhCN from "./messages/zh-CN.json";

function leafKeys(messages: Record<string, unknown>, prefix = ""): string[] {
  return Object.entries(messages).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return typeof value === "object" && value !== null ? leafKeys(value as Record<string, unknown>, path) : [path];
  }).sort();
}

describe("translation contracts", () => {
  it.each([{ locale: "en", messages: en }, { locale: "zh-CN", messages: zhCN }])("keeps $locale shared deletion guidance independent of execution mode", ({ messages }) => {
    expect(messages.IamWorkspace.deleteHint).not.toMatch(/mock|模拟/i);
    expect(messages.GroupWorkspace.liveDeleteConfirmHint).toMatch(/live IAM|真实删除命令/);
    expect(messages.GroupWorkspace.liveDeleteImpact).toMatch(/authoritative counts|权威数量/);
    expect(messages.GroupWorkspace.liveDeleteImpact).toMatch(/Users, policies and resources are not deleted|不会删除用户、策略或资源/);
  });

  it("provides names, descriptions and condition labels for every registered capability", () => {
    for (const messages of [en, zhCN]) {
      for (const service of policyServices) expect(messages.PolicyRules.services[service]).toBeTruthy();
      for (const action of policyActions) {
        expect(messages.PolicyRules.actionNames[action.id]).toBeTruthy();
        expect(messages.PolicyRules.actionDescriptions[action.id]).toBeTruthy();
        expect(messages.PolicyRules.types[action.resourceType]).toBeTruthy();
      }
      for (const key of policyConditionKeys) expect(messages.PolicyRules.conditionNames[key]).toBeTruthy();
    }
  });
  it("keeps the same translation keys in every supported locale", () => {
    expect(leafKeys(en)).toEqual(leafKeys(zhCN));
  });
  it.each(["zh-CN", "en"] as const)("formats every %s message with ICU, without missing-message fallbacks", (locale) => {
    const errors: unknown[] = [];
    const t = createTranslator({ locale, messages: locale === "en" ? en : zhCN, onError: (error) => errors.push(error) });
    for (const key of leafKeys(zhCN)) {
      const rendered = t(key as Parameters<typeof t>[0], { project: "Checkout", merged: 2, tested: 1, requirements: 1, tasks: 2, run: "pipeline-run-123", unread: 1, open: 1, closed: 2, round: 1, mr: 17, pending: 1, passed: 2, returned: 1, reviewer: "qa", environment: "development", added: 1, removed: 1, min: 5, seconds: 30, label: "状态: 启用", services: 2, service: "Logs", product: "paas", profile: "paas@4", template: "template@v1", resource: "application", statements: 3, rules: 2, actions: 4, resourceCount: 3, conditionCount: 1, allow: 3, deny: 1, compatible: 3, incompatible: 1, conditions: "Source IP", effect: "Allow", user: "preview-reader", path: "$.statement[0]", type: "topic", region: "region-a", name: "matrix-admin", email: "demo@example.invalid", address: "security@example.invalid", account: "org-preview", accountId: "org-preview", company: "Acme", tenant: "org-preview", used: 2, authority: "Current tenant", accessKey: "key-preview", session: "session-preview", source: "principal-preview", requestId: "request-preview", operation: "operation-preview", etag: '"17"', count: 2, title: "Task finished", state: "Unread", status: "Archived", shown: 2, loaded: 10, action: "Disable", page: 1, pages: 2, current: 2, observed: 1, notObserved: 1, unknown: 1, generation: 2, total: 5, hits: 3, excluded: 1, noDelivery: 2, active: 1, selected: 2, results: 3, remaining: 10, needed: 20, index: 1, sequence: 42, attempt: 2, host: "checkout", policies: 2, groups: 1, users: 3, members: 3, number: 1, limit: 5, maximum: 200, version: 2, versions: "v1, v2", revision: 4, kind: "Switch default", sid: "statement-1", policy: "policy-1", decision: "Allow", max: 60, minutes: 30, days: 7, day: "2027-01-10", release: "v1.2", reports: 20, id: "org-preview", outcome: "Failed", reason: "Protected identity", code: "000000", password: "preview-only", time: "09:30", key: "environment", keys: "environment", value: "production", side: locale === "en" ? "Before" : "变更前", before: 1, after: 2 });
      expect(rendered.trim().length).toBeGreaterThan(0);
      expect(rendered).not.toContain("{name}");
    }
    expect(errors).toEqual([]);
  });
});
