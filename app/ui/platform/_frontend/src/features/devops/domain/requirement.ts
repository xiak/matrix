export const risks = ["LOW", "MEDIUM", "HIGH"] as const;
export const decisions = {
  DRAFT: ["APPROVE", "RETURN", "DEFER"],
  REVIEWED: ["ACCEPT", "REPORT_DEFECT", "DEFER"],
  RETURNED: [], DEFERRED: [], ACCEPTED: ["REPORT_DEFECT"], DEFECT: []
} as const;
export type RequirementState = keyof typeof decisions;
export type Decision = typeof decisions[RequirementState][number];
export const outcome = {
  SAVE: "DRAFT", APPROVE: "REVIEWED", RETURN: "RETURNED", DEFER: "DEFERRED",
  ACCEPT: "ACCEPTED", REPORT_DEFECT: "DEFECT"
} as const satisfies Record<Decision | "SAVE", RequirementState>;

export const validRequirementId = (id: string) => typeof id === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(id);
export const limits = { title: 120, release: 64, design: 1500, criteria: 1500, reason: 240 } as const;
export function validText(field: keyof typeof limits, value: string) {
  if (typeof value !== "string" || !value || value.trim() !== value || Array.from(value).length > limits[field]) return false;
  return !/\p{Cc}/u.test(field === "design" || field === "criteria" ? value.replaceAll("\n", "") : value);
}

export function planTime(value: string) {
  if (!/^[2-9]\d{3}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?$/.test(value)) return;
  const date = new Date(value + "Z");
  if (Number.isFinite(date.valueOf()) && date.toISOString().slice(0, 16) === value.slice(0, 16)) {
    return value + (value.length === 16 ? ":00Z" : "Z");
  }
}
