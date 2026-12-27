import { useCallback, useEffect, useState } from "react";
import { pipelineID, stages, states, validCursor, validSearch, type ChangeFilters } from "../repositories/delivery";

export type ChangeSelection = { pipelineId: string; runId: string; stage?: typeof stages[number] };
export type ChangeLocation = {
  project: string; mode: "changes" | "pipeline"; filters: ChangeFilters;
  cursors: string[];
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
  if (!filters || typeof filters.q !== "string" || !validSearch(filters.q) ||
      (filters.pipelineId !== "" && !id(filters.pipelineId)) ||
      (filters.status !== "" && !states.includes(filters.status))) return;
  if (selection != null && (!id(selection.pipelineId) || typeof selection.runId !== "string" ||
      !/^pipeline-run-[a-f0-9]{48}$/.test(selection.runId) ||
      (selection.stage !== undefined && !stages.includes(selection.stage)))) return;
  if (value.mode === "pipeline" && !selection) return;
  return value;
}

export function useChangeNavigation(owner: string | undefined) {
  const [location, setLocation] = useState(() => restore(owner));
  useEffect(() => {
    if (!owner) return;
    const read = () => setLocation(restore(owner));
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, [owner]);
  const visit = useCallback<Visit>((next, push = false) => {
    if (owner) {
      const state = { ...window.history.state };
      if (next) state.matrixChanges = { owner, location: next };
      else delete state.matrixChanges;
      if (push) window.history.pushState(state, "");
      else window.history.replaceState(state, "");
    }
    setLocation(next);
  }, [owner]);
  return { location, visit };
}
