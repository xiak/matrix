"use client";

import { createContext, useContext, useLayoutEffect, useMemo, type ReactNode } from "react";

// One successful view per participating directory. The shell owns this
// memory, not the router URL, browser storage or a module-level query cache.
type Entry = { partition?: string; position: unknown; display?: unknown; timer?: ReturnType<typeof setTimeout> };
type History = { entries: Map<symbol, Entry>; revision: number };
const HistoryContext = createContext<History | null>(null);
const displayLifetime = 120_000;

export function TableHistoryProvider({ scope, subscribe, children }: {
  scope: object | null | undefined;
  subscribe?: (clear: () => void) => () => void;
  children: ReactNode;
}) {
  const history = useMemo<History | null>(() => scope ? { entries: new Map(), revision: 0 } : null, [scope]);
  useLayoutEffect(() => {
    if (!history) return;
    const clear = () => {
      history.revision += 1;
      history.entries.forEach(entry => clearTimeout(entry.timer));
      history.entries.clear();
    };
    const stop = subscribe?.(clear);
    return () => {
      stop?.();
      history.entries.forEach(entry => clearTimeout(entry.timer));
      history.entries.clear();
    };
  }, [history, subscribe]);
  return <HistoryContext.Provider value={history}>{children}</HistoryContext.Provider>;
}

// Read once on entry. A pending navigation must never pair its new filter or
// cursor with old rows. Only publish after the matching read has committed.
export function useTableHistory<Position, Display = never>(slot: symbol, active = true, partition?: string) {
  const history = useContext(HistoryContext);
  return useMemo(() => {
    const entries = history?.entries;
    const revision = history?.revision;
    const candidate = active ? entries?.get(slot) : undefined;
    const saved = candidate?.partition === partition ? candidate : undefined;
    return {
      position: saved?.position as Position | undefined,
      get display() {
        return history?.revision === revision ? saved?.display as Display | undefined : undefined;
      },
      remember(position: Position, display?: Display) {
        // A response started before a mutation cannot repopulate an invalidated visit.
        if (!active || !entries || history?.revision !== revision) return;
        clearTimeout(entries.get(slot)?.timer);
        const entry: Entry = { partition, position, display };
        if (display !== undefined) entry.timer = setTimeout(() => { delete entry.display; }, displayLifetime);
        entries.set(slot, entry);
      },
      forget() {
        if (saved) delete saved.display;
        if (history?.revision !== revision) return;
        clearTimeout(entries?.get(slot)?.timer);
        entries?.delete(slot);
      }
    };
  }, [active, history, partition, slot]);
}
