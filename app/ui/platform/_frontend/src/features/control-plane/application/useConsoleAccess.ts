"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { consoleAccess } from "../domain/consoleAccess";

// Invalidate the observation during render, before a different actor can see
// the previous response. Completing an old read cannot expire a new session.
export function useConsoleRead<T>(read: (credential: string) => Promise<T>, active: boolean) {
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const [revision, setRevision] = useState(0);
  const owner = useMemo(() => active && credential ? { credential, read, revision } : null, [active, credential, read, revision]);
  const [result, setResult] = useState<{
    owner: NonNullable<typeof owner>; value?: T; error?: "denied" | "unavailable";
  }>();
  useEffect(() => {
    if (!owner) return;
    const { credential, read } = owner;
    let current = true;
    const timer = setTimeout(() => {
      current = false;
      setResult({ owner, error: "unavailable" });
    }, 12000);
    void Promise.resolve().then(async () => {
      if (!current) return;
      const value = await read(credential);
      if (current) setResult({ owner, value });
    }).catch((error: unknown) => {
      if (!current) return;
      if (error instanceof HttpProblem && error.status === 401) expire(credential);
      else setResult({ owner, error: error instanceof HttpProblem && error.status === 403 ? "denied" : "unavailable" });
    }).finally(() => clearTimeout(timer));
    return () => { current = false; clearTimeout(timer); };
  }, [expire, owner]);
  const owned = owner && result?.owner === owner ? result : null;
  return { value: owned?.value, error: owned?.error, loading: active && !owned, retry: useCallback(() => setRevision((n) => n + 1), []) };
}

export function useConsoleAccess(active: boolean) {
  const { current, takeRestoredIdentity } = useSession();
  const tenant = current?.session.organizationId;
  const actor = current?.session.principalId;
  const read = useCallback(async (credential: string) => {
    const identity = takeRestoredIdentity?.(credential) ?? await httpAccountRepository.currentIdentity(credential);
    if (identity.account.id !== tenant || identity.user.id !== actor || identity.user.accountId !== tenant ||
        identity.account.status !== "ACTIVE" || identity.user.status !== "ACTIVE") throw new Error("INVALID_IAM_IDENTITY");
    return { identity, access: consoleAccess(identity) };
  }, [tenant, actor, takeRestoredIdentity]);
  return useConsoleRead(read, active);
}
