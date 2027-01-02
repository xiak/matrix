import { useCallback, useEffect, useEffectEvent, useState } from "react";
import type { WorkTarget } from "../repositories/provisioning";
import { pipelineID, stages, states, validCursor, validMRScope, validSearch, validTaskPointer, type TaskPointer, type ChangeFilters } from "../repositories/delivery";

export function changePage(tab?: string) {
  return (["project-changes", "pipeline-runs", "quality", "logs", "artifacts", "security"] as const).find(id => id === tab);
}
export type TaskOrigin = TaskPointer & { inputDigest: string };
type CheckPosition = { runId: string; stage?: typeof stages[number] };
export type ChangeSelection = CheckPosition & { workflow?: true; task?: TaskOrigin; relatedInput?: string; pipelineId: string; replay?: CheckPosition };
export type ChangeLocation = {
  project: string; mode: "changes" | "pipeline"; filters: ChangeFilters;
  cursors: string[];
  fromWork?: true;
  pipelineFrom?: "project-changes" | "quality" | "pipeline-runs";
  // Undefined only on first entry. Null deliberately leaves the detail pane empty.
  selection?: ChangeSelection | null;
};
export type Visit = (next: ChangeLocation | undefined, push?: boolean) => void;
export const emptyFilters: ChangeFilters = { pipelineId: "", status: "", q: "" };
export function projectChanges(project: string): ChangeLocation {
  return { project, mode: "changes", filters: emptyFilters, cursors: [] };
}

// Keep the installed and combined route contracts intact. Only navigation hints
// live in browser history. Reauthorize every read, including a restored entry.
function restore(owner: string | undefined): ChangeLocation | undefined {
  if (!owner || typeof window === "undefined") return;
  const entry = window.history.state?.matrixChanges;
  if (entry?.owner !== owner) return;
  const value: ChangeLocation = entry.location;
  const id = (s: string) => typeof s === "string" && pipelineID.test(s);
  if (!value || !id(value.project) || !["changes", "pipeline"].includes(value.mode) ||
      !Array.isArray(value.cursors) || !value.cursors.every(validCursor)) return;
  const { filters, selection } = value;
  if (!filters || typeof filters.q !== "string" || !validSearch(filters.q) || !validMRScope(filters) ||
      (filters.repositoryBindingId !== undefined && !id(filters.repositoryBindingId)) ||
      (filters.pipelineId !== "" && !id(filters.pipelineId)) ||
      (filters.status !== "" && !states.includes(filters.status))) return;
  const validPosition = (item: CheckPosition) => item && typeof item.runId === "string" &&
    /^pipeline-run-[a-f0-9]{48}$/.test(item.runId) && (item.stage === undefined || stages.includes(item.stage));
  if (selection != null && (!id(selection.pipelineId) || !validPosition(selection))) return;
  if (selection?.replay !== undefined && (!validPosition(selection.replay) || selection.replay.runId === selection.runId)) return;
  if (selection?.workflow !== undefined && (selection.workflow !== true || value.mode !== "changes" ||
      selection.task !== undefined || selection.relatedInput !== undefined)) return;
  if (selection?.relatedInput !== undefined && (value.mode !== "changes" || selection.task !== undefined ||
      typeof selection.relatedInput !== "string" || !/^sha256:[a-f0-9]{64}$/.test(selection.relatedInput))) return;
  if (selection?.task !== undefined && (value.mode !== "changes" || !validTaskPointer(selection.task) ||
      typeof selection.task.inputDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(selection.task.inputDigest))) return;
  if (value.fromWork !== undefined && (value.fromWork !== true || !filters.pipelineId ||
      !/^pipeline-run-[a-f0-9]{48}$/.test(filters.q) || filters.status || filters.repositoryBindingId || value.cursors.length ||
      (selection && (selection.pipelineId !== filters.pipelineId || (selection.replay ?? selection).runId !== filters.q)))) return;
  if (value.mode === "pipeline") {
    if (!selection || !["project-changes", "quality", "pipeline-runs"].includes(value.pipelineFrom ?? "")) return;
  } else if (value.pipelineFrom !== undefined) return;
  return value;
}

export type TaskMR = NonNullable<ChangeFilters["gitLab"]> & { number: number; filter?: "number" | "link" };

export function validTaskMR(value?: TaskMR): value is TaskMR {
  return !!value && Number.isSafeInteger(value.number) && value.number > 0 &&
    (value.filter === undefined || value.filter === "number" || value.filter === "link") &&
    validMRScope({ q: "!" + value.number, status: "", pipelineId: "", gitLab: value });
}

export function sameTaskMR(mr: TaskMR | undefined, filters: ChangeFilters) {
  return validTaskMR(mr) && filters.gitLab?.binding === mr.binding && filters.gitLab.digest === mr.digest &&
    filters.q === "!" + mr.number;
}

// Only the registered page id is shareable. A project choice and change
// filters are scoped to this tab, tenant and session, and confer no access.
type Position = { tab?: string; byTask?: boolean; project?: string; home?: boolean; policy?: boolean;
  repositorySource?: { id: string; pages: string[] }; fromRepositories?: boolean;
  deskOrigin?: "projects" | "work"; fromDesk?: boolean; inbox?: WorkTarget;
  task?: { tab: string; id: string } & ({ run: string; mr?: never } | { mr: TaskMR; run?: never }) };
type Entry = { position: Position; location?: ChangeLocation };
const tabOf = (position: Position) => position.policy ? "plan-policy" : position.tab;
function readEntry(owner: string | undefined, pages?: ReadonlySet<string>): Entry {
  if (typeof window === "undefined") return { position: {} };
  const location = restore(owner);
  const tab = new URLSearchParams(window.location.search).get("tab");
  if (!pages) return { position: {}, location };
  if (!tab || !pages.has(tab)) return { position: {} };
  const saved = window.history.state?.matrixWorkspace;
  const value: Position | undefined = owner && saved?.owner === owner ? saved.position : undefined;
  if (value && tabOf(value) === tab && (!value.tab || pages.has(value.tab)) &&
      (!value.project || typeof value.project === "string" && pipelineID.test(value.project))) {
    return { position: value, location: changePage(value.tab) && value.project === location?.project &&
      (location?.mode !== "pipeline" || tab === "pipeline-runs") ? location : undefined };
  }
  return { position: { tab } };
}

function workspaceAddress() {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  url.searchParams.delete("tab");
  return url.pathname + url.search;
}

export function useChangeNavigation(owner: string | undefined, pages: ReadonlySet<string> | undefined, onRestore: () => void) {
  const [entry, setEntry] = useState(() => readEntry(owner, pages));
  const [workspace] = useState(workspaceAddress);
  const restored = useEffectEvent(onRestore);
  useEffect(() => {
    if (!owner && !pages) return;
    const read = () => {
      if (workspaceAddress() !== workspace) return;
      restored();
      setEntry(readEntry(owner, pages));
    };
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, [owner, pages, workspace]);
  const write = useCallback((position: Position, push = true, location?: ChangeLocation) => {
    if ((owner || pages) && workspaceAddress() === workspace) {
      const url = new URL(window.location.href);
      const tab = tabOf(position);
      if (pages) {
        if (tab && pages.has(tab)) url.searchParams.set("tab", tab);
        else url.searchParams.delete("tab");
      }
      const state = {
        ...(owner && location ? { matrixChanges: { owner, location } } : {}),
        ...(owner && pages && tab ? { matrixWorkspace: { owner, position } } : {}),
      };
      // Give Next the public history API. Copying its private state into a
      // new URL bypasses search-param updates.
      if (push) window.history.pushState(state, "", url);
      else window.history.replaceState(state, "", url);
    }
    setEntry({ position, location });
  }, [owner, pages, workspace]);
  const visit = useCallback<Visit>((next, push = false) => {
    write(next ? { project: next.project, tab: next.mode === "pipeline" ? "pipeline-runs" :
      entry.location?.pipelineFrom ?? changePage(entry.position.tab) ?? "project-changes",
      ...(next.project === entry.position.project && next.filters.repositoryBindingId ? {
        repositorySource: entry.position.repositorySource, fromRepositories: entry.position.fromRepositories
      } : {}),
      home: entry.position.home, task: next.project === entry.position.project &&
        (sameTaskMR(entry.position.task?.mr, next.filters) ||
          entry.position.task?.run === next.filters.q && next.selection?.runId === next.filters.q) ? entry.position.task : undefined } : entry.position.home ? { tab: "projects", home: true, project: entry.position.project } : {}, push, next);
  }, [entry.location?.pipelineFrom, entry.position, write]);
  return { ...entry, visit, write };
}
