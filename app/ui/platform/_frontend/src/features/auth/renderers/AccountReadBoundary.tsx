"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ReadBoundary, useContentPageRecheck, useCursorPagination, type CursorPosition, type ReadStatus } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { accountError, useAccountAccess } from "../application/AccountAccessProvider";
import type { AccountDirectoryKind } from "../scenes/accountAccessScene";

export type AccountReadStatus = ReadStatus;

type DirectoryWindow<T> = { items: T[]; nextAfter: string | null };

// Groups and roles search within the windows the operator has opened. Replay
// that many windows using fresh continuations, never the old authorization.
export function useAccumulatedDirectory<T>(
  client: { list(after?: string): Promise<DirectoryWindow<T>> } | null | undefined,
  id: (item: T) => string, initialWindows = 1
) {
  const t = useTranslations("AccountAccess");
  const generation = useRef(0);
  const initial = useRef<{ owner: typeof client; attempt: number; request: Promise<DirectoryWindow<T>> } | null>(null);
  const [attempt, retry] = useState(0);
  const [result, setResult] = useState<{
    owner: typeof client; items: T[]; windows: number; nextAfter: string | null;
  }>();
  const [failure, setFailure] = useState<{ owner: typeof client; attempt: number; message: string }>();
  const [more, setMore] = useState(false);
  const [moreError, setMoreError] = useState<string>();
  const error = failure?.owner === client && failure?.attempt === attempt ? failure.message : undefined;
  const checking = !!result && result.owner !== client;
  useContentPageRecheck(checking && !error);
  useEffect(() => {
    if (!client) return;
    const owner = client;
    const ticket = ++generation.current;
    async function read() {
      // Effect replay can attach a new consumer to the same outstanding read.
      if (initial.current?.owner !== owner || initial.current.attempt !== attempt) {
        initial.current = { owner, attempt, request: owner.list() };
      }
      const first = initial.current.request;
      const items: T[] = [];
      const seen = new Set<string>();
      let after: string | null = null;
      let windows = 0;
      do {
        const page: DirectoryWindow<T> = await (after ? owner.list(after) : first);
        if (ticket !== generation.current) return;
        for (const item of page.items) {
          if (seen.has(id(item))) throw new Error("DUPLICATE_DIRECTORY_ITEM");
          seen.add(id(item));
          items.push(item);
        }
        after = page.nextAfter;
        windows++;
      } while (after && windows < initialWindows);
      setMore(false);
      setMoreError(undefined);
      setResult({ owner: client, items, windows, nextAfter: after });
    }
    void read().catch(reason => {
      if (ticket !== generation.current) return;
      setResult(undefined);
      setFailure({ owner: client, attempt, message: t(`errors.${accountError(reason)}`) });
    }).finally(() => {
      if (ticket === generation.current) initial.current = null;
    });
    return () => { generation.current = ticket + 1; };
  }, [attempt, client, id, initialWindows, t]);

  async function loadMore() {
    if (!client || !result?.nextAfter || more || checking) return;
    const ticket = generation.current;
    setMore(true);
    setMoreError(undefined);
    try {
      const page = await client.list(result.nextAfter);
      if (generation.current !== ticket) return;
      const known = new Set(result.items.map(id));
      if (page.items.some(item => known.has(id(item)))) throw new Error("DUPLICATE_DIRECTORY_ITEM");
      setResult({ owner: client, items: [...result.items, ...page.items], nextAfter: page.nextAfter, windows: result.windows + 1 });
    } catch (reason) {
      if (generation.current !== ticket) return;
      const message = t(`errors.${accountError(reason)}`);
      if (reason instanceof HttpProblem && (reason.status === 401 || reason.status === 403)) {
        setResult(undefined);
        setFailure({ owner: client, attempt, message });
      } else setMoreError(message);
    } finally {
      if (ticket === generation.current) setMore(false);
    }
  }
  return { result, checking, error, more, moreError, loadMore, retry: () => retry(current => current + 1) };
}
type AccountFailureStatus = Exclude<AccountReadStatus, "loading" | "ready" | "empty">;

type StateCopy = { title: string; description: string; action?: ReactNode };

type AccountReadBoundaryProps = {
  children?: ReactNode;
  empty?: StateCopy;
  failure?: StateCopy;
  loading: ReactNode;
  onRetry?(): void;
  problem?: HttpProblem | null;
  retryDisabled?: boolean;
  retryLabel?: string;
  status: AccountReadStatus;
};

export function AccountReadBoundary({ children, empty, failure, loading, onRetry, problem, retryDisabled = false, retryLabel, status }: AccountReadBoundaryProps) {
  const t = useTranslations("AccountReadBoundary");
  const failureStatus: AccountFailureStatus = status === "loading" || status === "ready" || status === "empty" ? "unavailable" : status;
  const description = failure?.description ?? t(`descriptions.${failureStatus}`);
  return <ReadBoundary status={status} loading={loading} empty={empty}
    failure={{ ...failure, title: failure?.title ?? t(`titles.${failureStatus}`), description: status === "forbidden" ? `${description} ${t("forbiddenRecovery")}` : description }}
    labels={{ retry: retryLabel ?? t("retry"), copyDiagnostic: t("copyDiagnostic"), copied: t("copied"), copyFailed: t("copyFailed") }}
    diagnostic={problem ? { requestId: problem.requestId, status: problem.status, code: problem.code } : undefined}
    retryDisabled={retryDisabled} onRetry={status === "unavailable" ? onRetry : undefined}>{children}</ReadBoundary>;
}

// IAM empty cursors restart a directory. Keep only the opaque anchors so
// revisiting a batch goes through the same authorized read as going forward.
export function useAccountDirectoryPagination(after: string | null | undefined, read?: (cursor: string) => void, onChange?: () => void,
  initial?: CursorPosition & { anchors: string[] }) {
  const [anchors, setAnchors] = useState(initial?.anchors ?? [""]);
  const index = anchors.length - 1;
  function visit(next: string[]) {
    setAnchors(next);
    read?.(next[next.length - 1]!);
  }
  const pager = useCursorPagination({
    index, onChange, initial,
    first: () => visit([""]),
    previous: read ? () => visit(anchors.slice(0, index)) : undefined,
    next: read && after ? () => visit([...anchors, after]) : undefined
  });
  return { ...pager, index, anchors, restart() { setAnchors([""]); pager.reset(); } };
}

export function AccountDirectoryReadFailure({ kind, onRetry }: { kind: AccountDirectoryKind; onRetry?(): void }) {
  const t = useTranslations("AccountAccess.directoryReadFailure");
  const access = useAccountAccess();
  return <AccountReadBoundary status="unavailable" loading={null} failure={{ title: t(`titles.${kind}`), description: t("hint") }}
    retryDisabled={access.loading || access.busy} retryLabel={t(access.loading ? "loading" : "retry")}
    onRetry={() => { onRetry?.(); void access.retryDirectory(kind); }}>
    {null}
  </AccountReadBoundary>;
}
