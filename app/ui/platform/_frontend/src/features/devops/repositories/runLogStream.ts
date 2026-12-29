import { HttpProblem, requestPlatform } from "@/infrastructure/http/jsonRequest";
import type { ChangeFlow, DeliveryRoutes } from "./delivery";

export const maxOutputBytes = 8 * 1024 * 1024;
const maxLine = 1700 * 1024;
const encoder = new TextEncoder();
export type LogChunk = {
  sequence: number; nodeSequence?: number; step: { ordinal: 1 | 2; kind: "GO_TEST" | "GO_VET" }; content: string; expiresAt: string;
};
export type LogPosition = Pick<LogChunk, "sequence" | "nodeSequence" | "step">;
export type LogNode = { task: LogChunk["step"]["kind"]; attempt: number };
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
export type LogPair = { page: LogPage; insight: Insight; bytes: number; previews: LogPreview[] };
type Frame = { type: "PAGE"; page: LogPage; previews?: LogPreview[] } | Insight |
  { type: "END"; runId: string; node?: LogNode; nextSequence: number; reason: "COMPLETE" | "CONTINUE" | "DENIED" | "UNAVAILABLE" };
type Request = {
  prefix: DeliveryRoutes["devops"]; credential: string; runId: string; cursor: number; locale: string;
  signal: AbortSignal; receive(pair: LogPair): void; states: readonly Insight["state"][]; node?: LogNode;
};

function invalid(): never { throw new Error("INVALID_RUN_LOG_STREAM"); }
const sequence = (n: number) => Number.isSafeInteger(n) && n >= 0 && n <= maxOutputBytes;
const instant = (s: string) => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) &&
  Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0, 19) === s.slice(0, 19);

// A node publishes one batch. The catalog ordinal identifies the task, not
// its arrival order. Only a change of node can reset the local position.
export function followsLogPosition(previous: LogPosition, chunk: LogPosition) {
  if (chunk.nodeSequence === undefined) {
    return previous.nodeSequence === undefined && chunk.step.ordinal >= previous.step.ordinal;
  }
  if (previous.nodeSequence === undefined) return false;
  return previous.step.ordinal === chunk.step.ordinal
    ? chunk.nodeSequence === previous.nodeSequence + 1 && chunk.sequence === previous.sequence + 1
    : chunk.nodeSequence === 1 && previous.nodeSequence === previous.sequence;
}

// Preserve sub-millisecond precision for a chunk read just before its deadline.
const timestamp = (s: string) => s.slice(0, 19) + s.slice(20, -1).padEnd(9, "0");

function sameNode(actual?: LogNode, expected?: LogNode) {
  return expected === undefined ? actual === undefined : !!actual && Object.keys(actual).length === 2 &&
    actual.task === expected.task && actual.attempt === expected.attempt;
}

export function checkLogPage(p: LogPage, id: string, cursor: number, node?: LogNode) {
  if (p.apiVersion !== "devops.matrix.xiak.com/v1" || p.kind !== "PipelineRunLogPage" ||
      p.runId !== id || p.afterSequence !== cursor || !sequence(p.nextSequence) || !instant(p.readAt) ||
      typeof p.truncated !== "boolean" || typeof p.hasMore !== "boolean" || !Array.isArray(p.chunks) ||
      p.chunks.length > 4 || (p.hasMore && p.chunks.length !== 4)) invalid();
  if (!sameNode(p.node, node) || (node && p.truncated && p.chunks.length !== 0)) invalid();
  let bytes = 0;
  let previous: LogPosition | undefined;
  for (const chunk of p.chunks) {
    const { step, nodeSequence } = chunk;
    if (nodeSequence !== undefined && (!Number.isSafeInteger(nodeSequence) || nodeSequence < 1 ||
        nodeSequence > 1024 || nodeSequence > chunk.sequence || chunk.sequence - nodeSequence > 1024)) invalid();
    if (previous && (!followsLogPosition(previous, chunk) ||
        (nodeSequence !== undefined && chunk.sequence !== previous.sequence + 1))) invalid();
    if (node && (step.kind !== node.task || nodeSequence === undefined)) invalid();
    // A sibling can own the first blocks of a run. The selected node still starts at local block one.
    const first = node && !previous && cursor === 0;
    if (node && (nodeSequence === 1) !== Boolean(first)) invalid();
    if (!sequence(chunk.sequence) || chunk.sequence <= cursor || (!p.truncated && !first && chunk.sequence !== cursor + 1) ||
        !((step.ordinal === 1 && step.kind === "GO_TEST") || (step.ordinal === 2 && step.kind === "GO_VET")) ||
        !instant(chunk.expiresAt) || timestamp(chunk.expiresAt) <= timestamp(p.readAt) ||
        typeof chunk.content !== "string" || !chunk.content || /[^\P{Cc}\t\n]/u.test(chunk.content)) invalid();
    const length = encoder.encode(chunk.content).length;
    if (length > 65536) invalid();
    bytes += length;
    cursor = chunk.sequence;
    previous = chunk;
  }
  if (p.nextSequence !== cursor) invalid();
  return { page: p, bytes };
}

// Samples replace each other. Their byte offsets are local to a slot and
// never participate in archive ordering, window size or resume positions.
function checkPreviews(items: LogPreview[] | undefined, page: LogPage, state: Insight["state"]) {
  if (items === undefined) return [];
  if (state !== "VERIFYING" || !Array.isArray(items) || !items.length || items.length > (page.node ? 1 : 2)) invalid();
  const seen = new Set<string>();
  for (const sample of items) {
    const { node, content, throughBytes, observedAt, expiresAt } = sample;
    if (!node || Object.keys(sample).length !== 5 || Object.keys(node).length !== 2 || (page.node && !sameNode(node, page.node)) ||
        (node.task !== "GO_TEST" && node.task !== "GO_VET") || seen.has(node.task) ||
        !Number.isSafeInteger(node.attempt) || node.attempt < 1 || node.attempt > 100 ||
        page.chunks.some(chunk => chunk.step.kind === node.task || chunk.nodeSequence === undefined) ||
        !sequence(throughBytes) || !instant(observedAt) || !instant(expiresAt) ||
        timestamp(observedAt) > timestamp(page.readAt) || timestamp(expiresAt) <= timestamp(page.readAt) ||
        Date.parse(expiresAt) - Date.parse(observedAt) > 12000 ||
        typeof content !== "string" || !content.endsWith("\n") || /[^\P{Cc}\t\n]/u.test(content) ||
        encoder.encode(content).length > Math.min(4096, throughBytes) ||
        !content.slice(0, -1).split("\n").every(line => /^\[std(?:out|err)\] /.test(line))) invalid();
    seen.add(node.task);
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

export async function followRunLog({ prefix, credential, runId, cursor, locale, signal, receive, states, node }: Request) {
  if (!sequence(cursor) || (locale !== "zh-CN" && locale !== "en")) invalid();
  if (node !== undefined && (!node || (node.task !== "GO_TEST" && node.task !== "GO_VET") ||
      !Number.isInteger(node.attempt) || node.attempt < 1 || node.attempt > 100)) invalid();
  const filter = node ? "&node=" + node.task + "&attempt=" + node.attempt : "";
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
      pair = checkLogPage(frame.page, runId, cursor, node);
      previews = frame.previews;
    } else if (frame.type === "INSIGHT") {
      if (!pair || !sameNode(frame.node, node) || frame.runId !== runId || frame.stage !== "VERIFY" || frame.source !== "MATRIX" ||
          frame.format !== "MARKDOWN" || frame.observedAt !== pair.page.readAt || frame.throughSequence !== pair.page.nextSequence ||
          !states.includes(frame.state) || typeof frame.markdown !== "string" || !frame.markdown.trim() ||
          encoder.encode(frame.markdown).length > 8192) invalid();
      receive({ ...pair, insight: frame, previews: checkPreviews(previews, pair.page, frame.state) });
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
