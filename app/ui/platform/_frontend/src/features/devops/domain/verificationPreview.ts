// Dependencies point to an instance in this plan. A task version can appear
// more than once, each time with its own inputs and predecessors.
export const goChecks = ["GO_TEST", "GO_VET"] as const;
export const scriptIds = ["script-1", "script-2", "script-3", "script-4"] as const;
export type SourceID = typeof goChecks[number];
export type ScriptID = typeof scriptIds[number];
export type CheckID = SourceID | ScriptID;
export type FileSet = "ALL" | "GO";
export type PreviewNode = { needs: CheckID[] } & (
  { id: SourceID; parameters?: never } |
  { id: ScriptID; parameters: { fileSet: FileSet; maxFileKiB: string } }
);
const ids: readonly CheckID[] = [...goChecks, ...scriptIds];

export function isScript(id: string): id is ScriptID {
  return scriptIds.some(key => key === id);
}

export function isCheck(id: string): id is CheckID {
  return ids.some(key => key === id);
}

export function nextScript(nodes: PreviewNode[]) {
  return scriptIds.find(id => !nodes.some(node => node.id === id));
}

export function addScript(nodes: PreviewNode[], id: ScriptID): PreviewNode[] {
  const added: PreviewNode = { id, needs: [], parameters: { fileSet: "ALL", maxFileKiB: "1024" } };
  return [...nodes, added].sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
}

export function removeScript(nodes: PreviewNode[], id: ScriptID) {
  return nodes.filter(n => n.id !== id).map(n => ({ ...n, needs: n.needs.filter(key => key !== id) }));
}

export function fileLimit(text: string, range: { minKiB: number; maxKiB: number }) {
  const n = Number(text);
  return typeof text === "string" && /^[1-9][0-9]{0,5}$/.test(text) && n >= range.minKiB && n <= range.maxKiB ? n : undefined;
}

// A wave contains precisely the nodes whose predecessors were complete at
// its start. Canonical order also catches duplicate IDs and duplicate edges.
export function previewWaves(nodes: PreviewNode[]) {
  if (nodes[0]?.id !== goChecks[0] || nodes[1]?.id !== goChecks[1] || nodes.length > ids.length) return;
  const keys = nodes.map(n => n.id);
  const sorted = (names: CheckID[]) => names.every((id, i) => ids.indexOf(id) > (i ? ids.indexOf(names[i - 1]!) : -1));
  if (!sorted(keys) || nodes.some(n => !sorted(n.needs) || n.needs.some(id => id === n.id || !keys.includes(id)))) return;
  const done = new Set<CheckID>();
  const waves: CheckID[][] = [];
  while (done.size < nodes.length) {
    const ready = nodes.filter(n => !done.has(n.id) && n.needs.every(id => done.has(id))).map(n => n.id);
    if (!ready.length) return;
    waves.push(ready);
    for (const id of ready) done.add(id);
  }
  return waves;
}
