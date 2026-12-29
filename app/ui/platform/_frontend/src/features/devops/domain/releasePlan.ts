import { planTime, validRequirementId, validText, type RequirementState } from "./requirement";

export function validCheckResult(check: { status: string; failedIds: string[] }, included: Set<string>) {
  const { status, failedIds } = check;
  return Array.isArray(failedIds) && status === (failedIds.length ? "BLOCKED" : "PASSED") &&
    failedIds.every((id, i) => included.has(id) && (!i || id > failedIds[i - 1]!));
}

export type ReleasePlan = {
  release: string; opensAt: string; closesAt: string;
  requirements: { id: string; version: number }[];
};
export const planStatuses = ["UPCOMING", "OPEN", "EXPIRED", "CHANGED", "COMPLETED"] as const;
export type PlanStatus = typeof planStatuses[number];
const day = 24 * 60 * 60 * 1000;
export function wholeSecond(value: string) {
  return typeof value === "string" && value.length === 20 && planTime(value.slice(0, -1)) === value;
}

// Frozen plans remain readable outside their window. Time-dependent checks only apply to new commands.
export function validPlan(plan: ReleasePlan) {
  if (!plan || !validText("release", plan.release) || !wholeSecond(plan.opensAt) || !wholeSecond(plan.closesAt) ||
      !Array.isArray(plan.requirements) || !plan.requirements.length || plan.requirements.length > 20) return false;
  const duration = Date.parse(plan.closesAt) - Date.parse(plan.opensAt);
  let last = "";
  for (const item of plan.requirements) {
    if (!item || !validRequirementId(item.id) || item.id <= last || !Number.isSafeInteger(item.version) || item.version < 1) return false;
    last = item.id;
  }
  return duration > 0 && duration <= day;
}
type Schedule = {
  items: { id: string; version: number; release: string; plannedAt: string; state: RequirementState }[];
  nextAfter?: string;
};
export function preparePlan(release: string, from: string, until: string, page: Schedule, now: number) {
  if (page.nextAfter || page.items.length > 20) return "tooMany";
  if (!page.items.length) return "empty";
  if (page.items.some((entry) => entry.state !== "REVIEWED" || entry.release !== release)) return "unreviewed";
  const opensAt = planTime(from);
  const closesAt = planTime(until);
  if (!opensAt || !closesAt) return "enterWindow";
  const plan = { release, opensAt, closesAt, requirements: page.items.map(({ id, version }) => ({ id, version })) };
  if (!validPlan(plan)) return "duration";
  const start = Date.parse(opensAt);
  const end = Date.parse(closesAt);
  if (start > now + day) return "tooEarly";
  if (end <= now) return "closed";
  if (page.items.some(({ plannedAt }) => !(Date.parse(plannedAt) >= start && Date.parse(plannedAt) < end))) return "outside";
  return plan;
}

export function planStatusAt(batch: { plan?: ReleasePlan; planStatus?: PlanStatus; expiresAt?: string }, now: number) {
  const { plan, planStatus, expiresAt } = batch;
  if (!plan || (planStatus !== "OPEN" && planStatus !== "UPCOMING")) return planStatus;
  if (now >= Date.parse(plan.closesAt) || (expiresAt && now >= Date.parse(expiresAt))) return "EXPIRED";
  // A local clock can close a gate but cannot advance the server's UPCOMING decision.
  return now < Date.parse(plan.opensAt) ? "UPCOMING" : planStatus;
}
