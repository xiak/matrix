"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { AccountIdentity, FederationBinding, FederationProvider, User } from "../domain/accounts";
import { httpAccountRepository, httpFederationRepository } from "../repositories/httpIamRepository";
import { useSession, useSessionCredential } from "./SessionProvider";

type Member = Pick<User, "id" | "displayName" | "loginName">;
type Directory = { providers: FederationProvider[]; members: Member[] };
type Issue = "denied" | "unavailable" | "conflict" | "rejected" | "unknown";

async function readDirectory(credential: string, accountId: string, rootId: string, withMembers: boolean, signal: AbortSignal) {
  const providers = await httpFederationRepository.list(credential, signal);
  const members: Member[] = [];
  // Discovery and configuration are independent. A partial directory must
  // never be used to drop existing bindings during a full replacement.
  if (withMembers && providers.length) {
    let cursor: string | undefined;
    const seen = new Set<string>();
    do {
      signal.throwIfAborted();
      const page = await httpAccountRepository.listUsers(credential, cursor);
      for (const { user } of page.items) {
        if (user.accountId !== accountId || seen.has(user.id)) throw new Error("INVALID_USER_SCOPE");
        seen.add(user.id);
        if (user.id !== rootId && user.status === "ACTIVE" && !user.mustChangePassword) {
          members.push({ id: user.id, loginName: user.loginName, displayName: user.displayName });
        }
      }
      if (page.nextAfter && (!page.items.length || page.nextAfter === cursor)) throw new Error("INVALID_DIRECTORY_CURSOR");
      cursor = page.nextAfter ?? undefined;
    } while (cursor);
  }
  return { providers, members };
}

export function useTenantFederation(identity: AccountIdentity, edit: boolean) {
  const { current, sessionRevision, phase, expire, isCurrentSession } = useSession();
  const credential = useSessionCredential();
  const [attempt, setAttempt] = useState(0);
  const accountId = identity.account.id;
  const rootId = identity.account.rootIdentity.principalId;
  const allowed = current?.session.organizationId === accountId && current.session.principalId === rootId &&
    identity.identityKind === "ROOT_IDENTITY" && identity.user.id === rootId && !identity.federation && !current.federation &&
    !identity.capabilities.some(rule => rule.action === "iam.account.read" && rule.available &&
      rule.resource.kind === "ACCOUNT" && rule.resource.id === "collection");
  const owner = useMemo(() => allowed && credential && phase === "authenticated"
    ? { credential, accountId, rootId, edit, sessionRevision, attempt } : null,
  [allowed, credential, phase, accountId, rootId, edit, sessionRevision, attempt]);
  const active = useRef(owner);
  const submitting = useRef(false);
  useLayoutEffect(() => {
    active.current = owner;
    submitting.current = false;
    return () => { active.current = null; };
  }, [owner]);
  const [result, setResult] = useState<{
    owner: NonNullable<typeof owner>; directory?: Directory; issue?: Issue; saving?: boolean; saved?: boolean;
  }>();
  const view = owner && owner === result?.owner ? result : undefined;
  useEffect(() => {
    if (!owner) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => {
      controller.abort();
      setResult({ owner, issue: "unavailable" });
    }, 15000);
    void readDirectory(owner.credential, owner.accountId, owner.rootId, owner.edit, controller.signal)
      .then(directory => {
        if (!controller.signal.aborted && active.current === owner) setResult({ owner, directory });
      }).catch((error: unknown) => {
        if (controller.signal.aborted || active.current !== owner) return;
        if (error instanceof HttpProblem && error.status === 401) expire(owner.credential, owner.sessionRevision);
        else setResult({ owner, issue: error instanceof HttpProblem && error.status === 403 ? "denied" : "unavailable" });
      }).finally(() => clearTimeout(timeout));
    return () => { clearTimeout(timeout); controller.abort(); };
  }, [expire, owner]);

  async function save(provider: FederationProvider, enabled: boolean, bindings: FederationBinding[]) {
    const directory = view?.directory;
    if (!owner?.edit || !directory?.providers.includes(provider) || view?.issue || submitting.current ||
        active.current !== owner || !isCurrentSession(owner.credential, owner.sessionRevision)) return;
    if (enabled && (!bindings.length || bindings.some(binding => !directory.members.some(user => user.id === binding.userId)))) return;
    submitting.current = true;
    setResult({ owner, directory, saving: true });
    try {
      const providers = await httpFederationRepository.replace(owner.credential, provider.providerId, {
        requestId: requestToken("ui-sso-"), expectedVersion: provider.version, enabled, bindings
      });
      if (active.current === owner) setResult({ owner, directory: { ...directory, providers }, saved: true });
    } catch (error) {
      if (active.current !== owner) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(owner.credential, owner.sessionRevision);
      else setResult({ owner, issue: status === 403 ? "denied" : status === 409 ? "conflict"
        : status === 400 || status === 422 ? "rejected" : "unknown" });
    } finally {
      if (active.current === owner) submitting.current = false;
    }
  }
  return { directory: view?.directory, issue: owner ? view?.issue : "denied" as const, saved: view?.saved,
    saving: Boolean(view?.saving), save, reload: () => setAttempt(n => n + 1) };
}
