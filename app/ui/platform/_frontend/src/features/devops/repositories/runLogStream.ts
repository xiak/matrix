import { HttpProblem, requestPlatform } from "@/infrastructure/http/jsonRequest";
import type { ChangeFlow, DeliveryRoutes } from "./delivery";

export const maxOutputBytes = 8 * 1024 * 1024;
const maxLine = 1700 * 1024;
const encoder = new TextEncoder();
export type LogChunk = {
  sequence: number; step: { ordinal: 1 | 2; kind: "GO_TEST" | "GO_VET" }; content: string; expiresAt: string;
};
type LogPage = {
  apiVersion: string; kind: string; runId: string; afterSequence: number; nextSequence: number;
  chunks: LogChunk[]; readAt: string; truncated: boolean; hasMore: boolean;
};
type Insight = {
  type: "INSIGHT"; stage: "VERIFY"; source: "MATRIX"; format: "MARKDOWN"; runId: string; throughSequence: number;
  state: ChangeFlow["checkState"]; observedAt: string; markdown: string;
};
export type LogPair = { page: LogPage; insight: Insight; bytes: number };
type Frame = { type: "PAGE"; page: LogPage } | Insight |
  { type: "END"; runId: string; nextSequence: number; reason: "COMPLETE" | "CONTINUE" | "DENIED" | "UNAVAILABLE" };
type Request = {
  prefix: DeliveryRoutes["devops"]; credential: string; runId: string; cursor: number; locale: string;
  signal: AbortSignal; receive(pair: LogPair): void; states: readonly Insight["state"][];
};

function invalid(): never { throw new Error("INVALID_RUN_LOG_STREAM"); }
const sequence = (n: number) => Number.isSafeInteger(n) && n >= 0 && n <= maxOutputBytes;
const instant = (s: string) => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) &&
  Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0, 19) === s.slice(0, 19);

function checkPage(p: LogPage, id: string, cursor: number) {
  if (p.apiVersion !== "devops.matrix.xiak.com/v1" || p.kind !== "PipelineRunLogPage" ||
      p.runId !== id || p.afterSequence !== cursor || !sequence(p.nextSequence) || !instant(p.readAt) ||
      typeof p.truncated !== "boolean" || typeof p.hasMore !== "boolean" || !Array.isArray(p.chunks) ||
      p.chunks.length > 4 || (p.hasMore && p.chunks.length !== 4)) invalid();
  let bytes = 0;
  let ordinal = 0;
  for (const chunk of p.chunks) {
    const step = chunk.step;
    if (!sequence(chunk.sequence) || chunk.sequence <= cursor || (!p.truncated && chunk.sequence !== cursor + 1) ||
        !((step.ordinal === 1 && step.kind === "GO_TEST") || (step.ordinal === 2 && step.kind === "GO_VET")) ||
        step.ordinal < ordinal || !instant(chunk.expiresAt) || Date.parse(chunk.expiresAt) <= Date.parse(p.readAt) ||
        typeof chunk.content !== "string" || !chunk.content || /[^\P{Cc}\t\n]/u.test(chunk.content)) invalid();
    const length = encoder.encode(chunk.content).length;
    if (length > 65536) invalid();
    bytes += length;
    cursor = chunk.sequence;
    ordinal = step.ordinal;
  }
  if (p.nextSequence !== cursor) invalid();
  return { page: p, bytes };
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

export async function followRunLog({ prefix, credential, runId, cursor, locale, signal, receive, states }: Request) {
  if (!sequence(cursor) || (locale !== "zh-CN" && locale !== "en")) invalid();
  const response = await requestPlatform(prefix + "runs/" + runId + "/log-stream?afterSequence=" + cursor + "&lang=" + locale, {
    signal, cache: "no-store", headers: { Authorization: "Bearer " + credential, Accept: "application/x-ndjson" }
  });
  if (response.status !== 200 || !response.body ||
      response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/x-ndjson") {
    void response.body?.cancel().catch(() => {});
    throw new HttpProblem(response.status, "INVALID_LOG_RESPONSE");
  }
  let pair: ReturnType<typeof checkPage> | undefined;
  let result: "COMPLETE" | "CONTINUE" | undefined;
  let count = 0;
  let hasMore = false;
  for await (const frame of frames(response.body, signal)) {
    signal.throwIfAborted();
    if (frame.type === "END" && frame.reason === "DENIED") throw new HttpProblem(403, "FORBIDDEN");
    if (result) invalid();
    if (frame.type === "PAGE") {
      if (pair || ++count > 4) invalid();
      pair = checkPage(frame.page, runId, cursor);
    } else if (frame.type === "INSIGHT") {
      if (!pair || frame.runId !== runId || frame.stage !== "VERIFY" || frame.source !== "MATRIX" ||
          frame.format !== "MARKDOWN" || frame.observedAt !== pair.page.readAt || frame.throughSequence !== pair.page.nextSequence ||
          !states.includes(frame.state) || typeof frame.markdown !== "string" || !frame.markdown.trim() ||
          encoder.encode(frame.markdown).length > 8192) invalid();
      receive({ ...pair, insight: frame });
      cursor = frame.throughSequence;
      hasMore = pair.page.hasMore;
      pair = undefined;
    } else if (frame.type === "END" && !pair && count && frame.runId === runId && frame.nextSequence === cursor &&
      (frame.reason === "CONTINUE" || (frame.reason === "COMPLETE" && !hasMore))) {
      result = frame.reason;
    } else invalid();
  }
  return result ?? invalid();
}
