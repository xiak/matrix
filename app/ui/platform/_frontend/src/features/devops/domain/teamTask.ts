import { validText } from "./requirement";

// A release or preflight pins the active definition, never the task's latest proposal or revision counter.
export type TeamPin = { id: string; version: number; definitionDigest: string };

const printable = (s: string) => !/[\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(s);
export const validName = (s: string) => validText("release", s) && printable(s);
export const validReason = (s: string) => validText("reason", s) && printable(s);
export const validPin = (p: TeamPin) => !!p && typeof p.id === "string" && /^team-[0-9a-f]{32}$/.test(p.id) &&
  Number.isSafeInteger(p.version) && p.version > 0 && typeof p.definitionDigest === "string" &&
  /^sha256:[0-9a-f]{64}$/.test(p.definitionDigest);

export function teamPin({ id, version, definitionDigest }: TeamPin): TeamPin {
  return { id, version, definitionDigest };
}

export function samePin(a?: TeamPin, b?: TeamPin) {
  return a?.id === b?.id && a?.version === b?.version && a?.definitionDigest === b?.definitionDigest;
}
