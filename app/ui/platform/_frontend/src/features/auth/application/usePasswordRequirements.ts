"use client";

import { useEffect, useMemo, useState } from "react";
import { productPasswordRequirements, type PasswordRequirements } from "../domain/passwordEntry";
import type { PasswordRequirementsRequest } from "../repositories/iamRepository";
import { usePasswordRequirementReader } from "./SessionProvider";

type Purpose = PasswordRequirementsRequest["purpose"];
export type PasswordPolicy = { rules: PasswordRequirements; status: "ready" | "loading" | "unavailable" };
const baseline = { rules: productPasswordRequirements, status: "ready" } as const;

// Bound to one mounted workflow, its target and its current session. Typing
// never starts a request. Old IAM versions still enforce the final write.
export function usePasswordRequirements(purpose: Purpose | null, targetId?: string): PasswordPolicy {
  const read = usePasswordRequirementReader();
  const query = useMemo(() => purpose && read ? { purpose, targetId, read } : null, [purpose, targetId, read]);
  const [result, setResult] = useState<{ query: typeof query; policy: PasswordPolicy }>();
  useEffect(() => {
    if (!query) return;
    const controller = new AbortController();
    const { signal } = controller;
    // React's development mount replay must not dispatch two challenge reads.
    void Promise.resolve().then(async () => {
      if (signal.aborted) return;
      let policy: PasswordPolicy;
      try {
        const rules = await query.read(query.purpose, query.targetId, signal);
        policy = rules ? { rules, status: "ready" } : { ...baseline, status: "unavailable" };
      } catch {
        policy = { ...baseline, status: "unavailable" };
      }
      if (!signal.aborted) setResult({ query, policy });
    });
    return () => controller.abort();
  }, [query]);
  if (!query) return baseline;
  return result?.query === query ? result.policy : { ...baseline, status: "loading" };
}
