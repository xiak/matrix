"use client";

import { useRef, useState } from "react";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";

// Only authoritative 4xx rejections permit editing. After a transport loss read
// back the aggregate before issuing a new command. Never cache a command body.
export function useEnterpriseCommand() {
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const lock = useRef(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<{
    reason: "conflict" | "uncertain" | "passwordRejected" | "invalid" | "denied" | "missing"; requestId: string;
  }>();
  const blocked = !!failure && failure.reason !== "invalid" && failure.reason !== "passwordRejected";

  async function submit<T>(execute: (credential: string, requestId: string) => Promise<T>) {
    if (lock.current || !credential || blocked) return;
    lock.current = true;
    setBusy(true);
    const requestId = crypto.randomUUID();
    try {
      const result = await execute(credential, requestId);
      setFailure(undefined);
      return result;
    } catch (error) {
      if (error instanceof HttpProblem && error.status === 401) {
        expire(credential);
        return;
      }
      const status = error instanceof HttpProblem ? error.status : 0;
      const reason = status === 422 && error instanceof HttpProblem && error.code === "iam.password.rejected" ? "passwordRejected" :
        status === 403 ? "denied" : status === 404 ? "missing" : status === 409 ? "conflict" :
        status === 400 || status === 422 ? "invalid" : "uncertain";
      setFailure({ reason, requestId });
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  return { submit, busy, failure, blocked, clear: () => { if (!blocked) setFailure(undefined); } };
}
