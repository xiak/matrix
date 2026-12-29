import { HttpProblem, requestPlatform } from "@/infrastructure/http/jsonRequest";
import { isScript, type CheckID, type ScriptID, type SourceID } from "../domain/verificationPreview";
import type { ChangeFlow, DeliveryRoutes } from "./delivery";

const maxOutputBytes = 8 * 1024 * 1024;
const maxLine = 1700 * 1024;
const encoder = new TextEncoder();
export type LogNode = { attempt: number } & (
  { task: SourceID; nodeId?: never } | { task: "SOURCE_FILE_SIZE"; nodeId: ScriptID }
);
export type LogChunk = {
  sequence: number; nodeSequence?: number; attempt?: number; nodeId?: ScriptID;
  step: { ordinal: 1 | 2 | 4; kind: LogNode["task"] }; content: string; expiresAt: string;
};
export type LogPosition = Pick<LogChunk, "sequence" | "nodeSequence" | "step" | "nodeId" | "attempt">;

export function logNode(id: CheckID, attempt: number): LogNode {
  return isScript(id) ? { task: "SOURCE_FILE_SIZE", nodeId: id, attempt } : { task: id, attempt };
}

export function logID(node: LogNode) {
  return node.nodeId ?? node.task;
}

export function chunkID(chunk: LogPosition): CheckID {
  return chunk.nodeId ?? (chunk.step.kind as SourceID);
}

export type LogPage = {
  apiVersion: string; kind: string; runId: string; afterSequence: number; nextSequence: number;
  node?: LogNode; chunks: LogChunk[]; readAt: string; truncated: boolean; hasMore: boolean;
};
type Insight = {
  node?: LogNode;
  type: "INSIGHT"; stage: "VERIFY"; source: "MATRIX"; format: "MARKDOWN"; runId: string; throughSequence: number;
  state: ChangeFlow["checkState"]; observedAt: string; markdown: string;
};
export type LogPreview = { node: LogNode; content: string; throughBytes: number; observedAt: string; expiresAt: string };
export type LogPair = { page: LogPage; insight: Insight; history: LogHistory; previews: LogPreview[] };
type Frame = { type: "PAGE"; page: LogPage; previews?: LogPreview[] } | Insight |
  { type: "END"; runId: string; node?: LogNode; nextSequence: number; reason: "COMPLETE" | "CONTINUE" | "DENIED" | "UNAVAILABLE" };
type Request = {
  prefix: DeliveryRoutes["devops"]; credential: string; runId: string; cursor: number; locale: string;
  signal: AbortSignal; receive(pair: LogPair): void; states: readonly Insight["state"][]; node?: LogNode; history?: LogHistory;
};

function invalid(): never { throw new Error("INVALID_RUN_LOG_STREAM"); }
const sequence = (n: number) => Number.isSafeInteger(n) && n >= 0 && n <= maxOutputBytes;
const instant = (s: string) => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) &&
  Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0, 19) === s.slice(0, 19);

const attempt = (n?: number) => n !== undefined && Number.isSafeInteger(n) && n >= 1 && n <= 100;
function validNode(node: LogNode) {
  return !!node && attempt(node.attempt) && (node.task === "SOURCE_FILE_SIZE"
    ? Object.keys(node).length === 3 && isScript(node.nodeId)
    : Object.keys(node).length === 2 && (node.task === "GO_TEST" || node.task === "GO_VET"));
}

export function logFilter(node: LogNode) {
  if (!validNode(node)) invalid();
  return "&node=" + logID(node) + "&attempt=" + node.attempt;
}

// A complete archive batch is scoped to a single instance and attempt.
// Catalog ordinals name task kinds and do not order independent instances.
export function followsLogPosition(previous: LogPosition, chunk: LogPosition) {
  if (chunk.nodeSequence === undefined) {
    return previous.nodeSequence === undefined && chunk.step.ordinal >= previous.step.ordinal;
  }
  if (previous.nodeSequence === undefined) return false;
  return chunkID(previous) === chunkID(chunk) && chunk.attempt === previous.attempt
    ? chunk.nodeSequence === previous.nodeSequence + 1 && chunk.sequence === previous.sequence + 1
    : chunk.nodeSequence === 1 && chunk.attempt! >= previous.attempt!;
}

// Keep only ordering metadata between requests, independently of the rendered text window.
export type LogHistory = { last?: LogPosition; archived: ReadonlyMap<CheckID, number>; bytes: number };

function extendHistory(history: LogHistory | undefined, chunks: LogChunk[], pageBytes: number): LogHistory {
  const bytes = (history?.bytes ?? 0) + pageBytes;
  if (bytes > maxOutputBytes) invalid();
  let last = history?.last;
  const archived = new Map(history?.archived);
  for (const chunk of chunks) {
    if (last && !followsLogPosition(last, chunk)) invalid();
    if (chunk.nodeSequence !== undefined) {
      const id = chunkID(chunk);
      if (chunk.nodeSequence === 1 && (archived.get(id) ?? 0) >= chunk.attempt!) invalid();
      archived.set(id, chunk.attempt!);
    }
    const { sequence, nodeSequence, step, nodeId, attempt } = chunk;
    last = { sequence, nodeSequence, step, nodeId, attempt };
  }
  return { last, archived, bytes };
}

// Preserve sub-millisecond precision for a chunk read just before its deadline.
const timestamp = (s: string) => s.slice(0, 19) + s.slice(20, -1).padEnd(9, "0");

function sameNode(actual?: LogNode, expected?: LogNode) {
  return expected === undefined ? actual === undefined : !!actual && validNode(actual) &&
    actual.task === expected.task && actual.nodeId === expected.nodeId && actual.attempt === expected.attempt;
}

export function checkLogPage(p: LogPage, id: string, cursor: number, node?: LogNode, prior?: LogHistory) {
  if (p.apiVersion !== "devops.matrix.xiak.com/v1" || p.kind !== "PipelineRunLogPage" ||
      p.runId !== id || p.afterSequence !== cursor || !sequence(p.nextSequence) || !instant(p.readAt) ||
      typeof p.truncated !== "boolean" || typeof p.hasMore !== "boolean" || !Array.isArray(p.chunks) ||
      p.chunks.length > 4 || (p.hasMore && p.chunks.length !== 4)) invalid();
  if (prior?.last && prior.last.sequence !== cursor) invalid();
  if (!sameNode(p.node, node) || (node && p.truncated && p.chunks.length !== 0)) invalid();
  let bytes = 0;
  let previous: LogPosition | undefined;
  for (const chunk of p.chunks) {
    const { step, nodeSequence } = chunk;
    if (nodeSequence !== undefined) {
      if (!Number.isSafeInteger(nodeSequence) || nodeSequence < 1 || nodeSequence > 1024 ||
          nodeSequence > chunk.sequence || chunk.sequence - nodeSequence > 5 * 1024 || !attempt(chunk.attempt)) invalid();
    } else if (chunk.attempt !== undefined || chunk.nodeId !== undefined) invalid();
    if (step.kind === "SOURCE_FILE_SIZE" ? step.ordinal !== 4 || !chunk.nodeId || !isScript(chunk.nodeId) :
        chunk.nodeId !== undefined || !((step.ordinal === 1 && step.kind === "GO_TEST") ||
          (step.ordinal === 2 && step.kind === "GO_VET"))) invalid();
    if (previous && nodeSequence !== undefined && chunk.sequence !== previous.sequence + 1) invalid();
    if (node && (step.kind !== node.task || chunk.nodeId !== node.nodeId ||
        chunk.attempt !== node.attempt || nodeSequence === undefined)) invalid();
    // A sibling can own the first blocks of a run. The selected node still starts at local block one.
    const first = node && !previous && cursor === 0;
    if (node && (nodeSequence === 1) !== Boolean(first)) invalid();
    if (!sequence(chunk.sequence) || chunk.sequence <= cursor || (!p.truncated && !first && chunk.sequence !== cursor + 1) ||
        !instant(chunk.expiresAt) || timestamp(chunk.expiresAt) <= timestamp(p.readAt) ||
        typeof chunk.content !== "string" || !chunk.content || /[^\P{Cc}\t\n]/u.test(chunk.content)) invalid();
    const length = encoder.encode(chunk.content).length;
    if (length > 65536) invalid();
    bytes += length;
    cursor = chunk.sequence;
    previous = chunk;
  }
  if (p.nextSequence !== cursor) invalid();
  return { page: p, history: extendHistory(prior, p.chunks, bytes) };
}

// Samples replace each other. Their byte offsets are local to a slot and
// never participate in archive ordering, window size or resume positions.
function checkPreviews(items: LogPreview[] | undefined, { page, history }: ReturnType<typeof checkLogPage>, state: Insight["state"]) {
  if (items === undefined) return [];
  if (state !== "VERIFYING" || !Array.isArray(items) || !items.length || items.length > (page.node ? 1 : 6) ||
      (history.last && history.last.nodeSequence === undefined)) invalid();
  const seen = new Set<string>();
  for (const sample of items) {
    const { node, content, throughBytes, observedAt, expiresAt } = sample;
    if (!validNode(node) || Object.keys(sample).length !== 5 || (page.node && !sameNode(node, page.node)) ||
        seen.has(logID(node)) || (history.archived.get(logID(node)) ?? 0) >= node.attempt ||
        !sequence(throughBytes) || !instant(observedAt) || !instant(expiresAt) ||
        timestamp(observedAt) > timestamp(page.readAt) || timestamp(expiresAt) <= timestamp(page.readAt) ||
        Date.parse(expiresAt) - Date.parse(observedAt) > 12000 ||
        typeof content !== "string" || !content.endsWith("\n") || /[^\P{Cc}\t\n]/u.test(content) ||
        encoder.encode(content).length > Math.min(4096, throughBytes) ||
        !content.slice(0, -1).split("\n").every(line => /^\[std(?:out|err)\] /.test(line))) invalid();
    seen.add(logID(node));
  }
  return items;
}

// Split on LF bytes before decoding. An incomplete frame never advances the cursor.
async function* frames(body: ReadableStream<Uint8Array>, signal: AbortSignal) {
  const reader = body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const line = new Uint8Array(maxLine);
  let used = 0;
  try {
    while (true) {
      signal.throwIfAborted();
      const { value, done } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      for (let pos = 0; pos < value.length;) {
        const lf = value.indexOf(10, pos);
        const end = lf < 0 ? value.length : lf;
        if (used + end - pos > maxLine) invalid();
        line.set(value.subarray(pos, end), used);
        used += end - pos;
        if (lf < 0) break;
        yield JSON.parse(decoder.decode(line.subarray(0, used))) as Frame;
        used = 0;
        pos = end + 1;
      }
    }
    if (used) invalid();
  } finally {
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

export async function followRunLog({ prefix, credential, runId, cursor, locale, signal, receive, states, node, history }: Request) {
  if (!sequence(cursor) || (locale !== "zh-CN" && locale !== "en")) invalid();
  const filter = node === undefined ? "" : logFilter(node);
  const response = await requestPlatform(prefix + "runs/" + runId + "/log-stream?afterSequence=" + cursor + "&lang=" + locale + filter, {
    signal, cache: "no-store", headers: { Authorization: "Bearer " + credential, Accept: "application/x-ndjson" }
  });
  if (response.status !== 200 || !response.body ||
      response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/x-ndjson") {
    void response.body?.cancel().catch(() => {});
    throw new HttpProblem(response.status, "INVALID_LOG_RESPONSE");
  }
  let pair: ReturnType<typeof checkLogPage> | undefined;
  let previews: LogPreview[] | undefined;
  let result: "COMPLETE" | "CONTINUE" | undefined;
  let count = 0;
  let hasMore = false;
  for await (const frame of frames(response.body, signal)) {
    signal.throwIfAborted();
    if (frame.type === "END" && frame.reason === "DENIED") throw new HttpProblem(403, "FORBIDDEN");
    if (result) invalid();
    if (frame.type === "PAGE") {
      if (pair || ++count > 4) invalid();
      pair = checkLogPage(frame.page, runId, cursor, node, history);
      previews = frame.previews;
    } else if (frame.type === "INSIGHT") {
      if (!pair || !sameNode(frame.node, node) || frame.runId !== runId || frame.stage !== "VERIFY" || frame.source !== "MATRIX" ||
          frame.format !== "MARKDOWN" || frame.observedAt !== pair.page.readAt || frame.throughSequence !== pair.page.nextSequence ||
          !states.includes(frame.state) || typeof frame.markdown !== "string" || !frame.markdown.trim() ||
          encoder.encode(frame.markdown).length > 8192) invalid();
      receive({ ...pair, insight: frame, previews: checkPreviews(previews, pair, frame.state) });
      history = pair.history;
      cursor = frame.throughSequence;
      hasMore = pair.page.hasMore;
      pair = undefined;
      previews = undefined;
    } else if (frame.type === "END" && !pair && count && sameNode(frame.node, node) &&
      frame.runId === runId && frame.nextSequence === cursor &&
      (frame.reason === "CONTINUE" || (frame.reason === "COMPLETE" && !hasMore))) {
      result = frame.reason;
    } else invalid();
  }
  return result ?? invalid();
}
