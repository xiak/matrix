"use client";

import { memo, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { AlignLeft, ArrowDown, Check, ChevronDown, Copy, FlaskConical, GitCommitHorizontal, Pause, Play, ScanSearch, SquareTerminal, Terminal, X } from "lucide-react";
import { Alert, Brand, Button, Dialog, Spinner } from "@ui/xiak";
import { MarkdownSummary } from "@ui/xiak/markdown/MarkdownSummary";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ChangeFlow, deliveryClient } from "../repositories/delivery";
import { followsLogPosition, maxOutputBytes, type LogChunk, type LogNode, type LogPair, type LogPosition, type LogPreview } from "../repositories/runLogStream";
import styles from "./RunLogDialog.module.css";

type Reader = ReturnType<typeof deliveryClient>["log"]["follow"];
type Status = "loading" | "streaming" | "waiting" | "hidden" | "paused" | "complete" | "denied" | "interrupted";
type Output = { chunks: LogChunk[]; missing: boolean; trimmed: boolean; insight?: LogPair["insight"] };
const empty: Output = { chunks: [], missing: false, trimmed: false };

function append(output: Output, { page, insight }: LogPair): Output {
  // The paged reader remains available for the full log. Bound both text and DOM size here.
  const chunks = [...output.chunks, ...page.chunks];
  let size = 0, start = chunks.length;
  while (start > 0 && chunks.length - start < 64) {
    size += chunks[start - 1]!.content.length;
    if (size > 256 * 1024) break;
    start--;
  }
  return { chunks: chunks.slice(start), insight, missing: output.missing || page.truncated, trimmed: output.trimmed || start > 0 };
}

type Preview = LogPreview & { generation: number; rows: { text: string; key: string; order?: number }[] };

// A preview is a replacement window, not an append-only event. Reuse the
// overlapping suffix so that only new lines enter. Never retain dropped text.
function nextPreview(sample: LogPreview, previous?: Preview): Preview {
  if (previous?.content === sample.content) return { ...previous, ...sample };
  const lines: string[] = sample.content.match(/[^\n]*\n/g) ?? [];
  const generation = (previous?.generation ?? 0) + 1;
  const old = previous?.rows ?? [];
  // Repeated output (including identical adjacent lines) is meaningful.
  // Find the longest match ending at the old tail within the 4 KiB sample.
  let end = -1, overlap = 0;
  for (let i = 0; i < lines.length && overlap < old.length; i++) {
    let count = 0;
    while (count <= i && count < old.length && lines[i - count] === old[old.length - 1 - count]!.text) count++;
    if (count > overlap) {
      end = i;
      overlap = count;
    }
  }
  const first = Math.max(end + 1, lines.length - 4);
  const rows = lines.map((text, index) => {
    const distance = end - index;
    if (distance >= 0 && distance < overlap) return { text, key: old[old.length - 1 - distance]!.key };
    return { text, key: generation + "/" + index, order: index >= first ? index - first : undefined };
  });
  return { ...sample, generation, rows };
}

function useLogStream(reader: Reader, run: string, onExpired: () => void, node?: LogNode) {
  const locale = useLocale();
  const [status, setStatus] = useState<Status>("loading");
  const [output, setOutput] = useState(empty);
  const [previews, setPreviews] = useState<Preview[]>([]);
  const position = useRef<{ sequence: number; last?: LogPosition; bytes: number }>({ sequence: 0, bytes: 0 });
  const [following, setFollowing] = useState(true);
  const request = useRef<AbortController | undefined>(undefined);
  // Keep callbacks current without restarting an in-flight read on an unrelated render.
  const callbacks = useRef({ reader, onExpired });
  useLayoutEffect(() => { callbacks.current = { reader, onExpired }; });
  useEffect(() => {
    if (!following) return;
    let active = true;
    let renewal: ReturnType<typeof setTimeout> | undefined;
    let expirations: ReturnType<typeof setTimeout>[] = [];
    function replacePreviews(items: LogPreview[], readAt: string) {
      expirations.forEach(clearTimeout);
      const now = Math.max(Date.now(), Date.parse(readAt));
      const live = items.filter(p => Date.parse(p.expiresAt) > now);
      setPreviews(current => live.map(sample => nextPreview(sample, current.find(item =>
        Date.parse(item.expiresAt) > now && item.node.task === sample.node.task && item.node.attempt === sample.node.attempt))));
      expirations = live.map(p => setTimeout(() => {
        setPreviews(current => current.filter(item => item.node !== p.node));
      }, Date.parse(p.expiresAt) - now));
    }
    function stop() {
      clearTimeout(renewal);
      expirations.forEach(clearTimeout);
      setPreviews([]);
      request.current?.abort();
      request.current = undefined;
    }
    async function connect() {
      if (!active || document.hidden || request.current) return;
      const controller = new AbortController();
      request.current = controller;
      const { signal } = controller;
      const cursor = position.current.sequence;
      const timeout = setTimeout(() => {
        if (request.current !== controller) return;
        stop();
        setStatus("interrupted");
        setFollowing(false);
      }, 16000);
      signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
      try {
        const end = await callbacks.current.reader(run, cursor, locale, signal, pair => {
          signal.throwIfAborted();
          const { chunks, nextSequence } = pair.page;
          const current = position.current;
          if (pair.previews.some(p => current.last && (current.last.nodeSequence === undefined ||
              current.last.step.kind === p.node.task || current.last.nodeSequence < current.last.sequence))) {
            throw new Error("INVALID_LOG_PREVIEW");
          }
          const bytes = current.bytes + pair.bytes;
          if (bytes > maxOutputBytes || (chunks[0] && current.last && !followsLogPosition(current.last, chunks[0]))) {
            throw new Error("INVALID_LOG_ORDER");
          }
          const last = chunks.at(-1);
          position.current = { sequence: nextSequence, bytes, last: last
            ? { sequence: last.sequence, step: last.step, nodeSequence: last.nodeSequence } : current.last };
          setOutput(prev => append(prev, pair));
          replacePreviews(pair.previews, pair.page.readAt);
          setStatus(nextSequence ? "streaming" : "waiting");
        }, node);
        if (signal.aborted) return;
        if (end === "COMPLETE") {
          setStatus("complete");
          setFollowing(false);
        } else {
          renewal = setTimeout(connect, position.current.sequence === cursor ? 1000 : 0);
        }
      } catch (error) {
        if (signal.aborted) return;
        setFollowing(false);
        if (error instanceof HttpProblem && [401, 403, 404].includes(error.status)) {
          setOutput(empty);
          setStatus("denied");
          if (error.status === 401) callbacks.current.onExpired();
        } else setStatus("interrupted");
      } finally {
        clearTimeout(timeout);
        if (request.current === controller) request.current = undefined;
      }
    }
    function visibility() {
      stop();
      if (document.hidden) setStatus("hidden");
      else void connect();
    }
    document.addEventListener("visibilitychange", visibility);
    // Avoid issuing a second request on a development StrictMode mount.
    queueMicrotask(() => { if (active) visibility(); });
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", visibility);
      stop();
    };
  }, [following, run, locale, node]);
  function toggle() {
    request.current?.abort();
    setStatus(following ? "paused" : "loading");
    setFollowing(!following);
  }
  // Never paint a stale sample in the render that announces a pause,
  // interruption or completion, before effect cleanup cancels the timers.
  const live = following && (status === "waiting" || status === "streaming") ? previews : [];
  return { output, previews: live, status: status === "waiting" && live.length ? "streaming" : status, following, toggle };
}

// Keep protocol boundaries intact. The only decoration inside a preformatted
// block is its literal stream prefix. Dense blocks stay a single text node.
const LogText = memo(function LogText({ content }: { content: string }) {
  const parts = content.split(/(^\[std(?:out|err)\] )/gm);
  return <pre>{parts.length > 129 ? content : parts.map((part, i) => i % 2
    ? <span key={i} className={part === "[stderr] " ? styles.stderr : styles.stdout}>{part}</span>
    : part)}</pre>;
});

function PreviewText({ preview }: { preview: Preview }) {
  const track = useRef<HTMLPreElement>(null);
  const last = useRef<Element | null>(null);
  useLayoutEffect(() => {
    const el = track.current!;
    const anchor = last.current;
    last.current = el.lastElementChild;
    if (!anchor || anchor === last.current || !el.contains(anchor) || !el.animate ||
        !el.closest('[data-view="activity"][data-pinned="true"]') || scrollBehavior() === "instant") return;
    // The latest verified window already contains the overlap. Start at the
    // old bottom and move to the new one, counting wrapped lines by height.
    const travel = Math.min(el.offsetHeight - el.parentElement!.clientHeight,
      el.getBoundingClientRect().bottom - anchor.getBoundingClientRect().bottom);
    if (travel < 1) return;
    const style = getComputedStyle(el);
    const timing = style.getPropertyValue("--xiak-motion-dialog").trim();
    const duration = parseFloat(timing) * (timing.endsWith("ms") ? 1 : 1000);
    const roll = el.animate([{ transform: "translateY(" + travel + "px)" }, { transform: "none" }],
      { duration: duration * 3, easing: "ease-in-out" });
    return () => roll.cancel();
  }, [preview.rows]);
  return <div className={styles.tail}>
    <pre ref={track}>{preview.rows.map(({ text, key, order }) =>
      <span key={key} className={styles.sample} data-incoming={order}>
        <span className={text.startsWith("[stderr]") ? styles.stderr : styles.stdout}>{text.slice(0, 9)}</span>{text.slice(9)}
      </span>)}</pre>
  </div>;
}

type Batch = { task: LogNode["task"]; chunks: LogChunk[] };
function byTask(chunks: LogChunk[]) {
  const groups: Batch[] = [];
  for (const chunk of chunks) {
    const last = groups.at(-1);
    if (last?.task === chunk.step.kind) last.chunks.push(chunk);
    else groups.push({ task: chunk.step.kind, chunks: [chunk] });
  }
  return groups;
}

function CopyOutput({ name, read }: { name: string; read(): string }) {
  const t = useTranslations("PipelineConsole.stream");
  const [result, setResult] = useState<"copied" | "copyFailed">();
  useEffect(() => {
    if (!result) return;
    const timeout = setTimeout(() => setResult(undefined), 2400);
    return () => clearTimeout(timeout);
  }, [result]);
  const label = t("copyOutput", { name });
  return <>
    <Button iconOnly size="small" variant="ghost" className={styles.copy} aria-label={label} title={result ? t(result) : label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(read());
          setResult("copied");
        } catch {
          setResult("copyFailed");
        }
      }}>
      {result === "copied" ? <Check aria-hidden /> : <Copy aria-hidden />}
    </Button>
    <span role="status" className={styles.feedback}>{result && t(result)}</span>
  </>;
}

function TaskOutput({ batch, preview, single }: {
  single: boolean;
} & ({ batch: Batch; preview?: never } | { batch?: never; preview: Preview })) {
  const t = useTranslations("PipelineConsole.stream");
  const name = useTranslations("TaskMarket.names");
  const [expanded, setExpanded] = useState(true);
  const id = useId();
  const kind = preview ? preview.node.task : batch.task;
  const Icon = single ? Terminal : kind === "GO_TEST" ? FlaskConical : ScanSearch;
  const title = single ? t("nodeOutput") : name(kind);
  return <section className={styles.entry} data-log-preview={preview?.node.task} data-attempt={preview?.node.attempt}>
    <div className={styles.entryHeader}>
      <button type="button" className={styles.disclosure} aria-expanded={expanded} aria-controls={id}
        onClick={() => setExpanded(!expanded)}>
        <span className={styles.icon}><Icon aria-hidden /></span>
        <span className={styles.title}>{title}</span>
        <ChevronDown aria-hidden />
      </button>
      {preview ? <>
        <span className={styles.preview} title={t("preview")}>{t("live")}</span>
        {!single && <span className={styles.attempt}>{t("attempt", { attempt: preview.node.attempt })}</span>}
        <time dateTime={preview.observedAt}>{preview.observedAt.slice(11, 19)} UTC</time>
      </> : <span>{t("archive")}</span>}
      <CopyOutput name={name(kind)} read={() => preview ? preview.content : batch.chunks.map(chunk => chunk.content).join("")} />
    </div>
    <div id={id} hidden={!expanded} className={styles.code}>
      {preview ? <PreviewText preview={preview} /> :
        batch.chunks.map(chunk => <div key={chunk.sequence} data-log-sequence={chunk.sequence} data-log-step={kind}
          data-log-node-sequence={chunk.nodeSequence}>
          <div className={styles.sequence}>#{chunk.sequence} · {kind}{chunk.nodeSequence !== undefined &&
            " · " + t("nodeChunk", { sequence: chunk.nodeSequence })}</div>
          <LogText content={chunk.content} />
        </div>)}
    </div>
  </section>;
}

function Insight({ insight }: { insight: LogPair["insight"] }) {
  const t = useTranslations("PipelineConsole.stream");
  const state = useTranslations("PipelineConsole");
  return <section className={styles.entry} data-log-insight={insight.source} data-through-sequence={insight.throughSequence}>
    <div className={styles.entryHeader}>
      <span className={styles.avatar}><Brand variant="symbol" decorative /></span>
      <h3 className={styles.title}>Matrix</h3>
      <span>{t("source")}</span>
      <span className={styles.phase} data-phase={insight.state}>{state(insight.state)}</span>
      <time title={insight.observedAt} dateTime={insight.observedAt}>{insight.observedAt.slice(11, 19)} UTC</time>
    </div>
    <div className={styles.reply}>
      <MarkdownSummary markdown={insight.markdown} />
      {insight.throughSequence > 0 && <span className={styles.through}>{t("through", { count: insight.throughSequence })}</span>}
    </div>
  </section>;
}

function ViewSwitch({ raw, toggle, compact }: { raw: boolean; toggle(): void; compact?: boolean }) {
  const t = useTranslations("PipelineConsole.stream");
  const label = raw ? t("activity") : t("output");
  return <Button data-action="raw-log" size="small" variant="ghost" iconOnly={compact} className={styles.mode}
    aria-label={label} title={label} onClick={toggle}>
    {raw ? <AlignLeft aria-hidden /> : <Terminal aria-hidden />}{!compact && <span>{label}</span>}
  </Button>;
}

function scrollBehavior(): ScrollBehavior {
  return typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth";
}

function LogFeed({ output, previews, status, raw, flow }: Pick<ReturnType<typeof useLogStream>, "output" | "previews" | "status"> &
  { raw: boolean; flow?: ChangeFlow }) {
  const single = !flow;
  const t = useTranslations("PipelineConsole.stream");
  const pane = useRef<HTMLDivElement>(null);
  const [pinned, pin] = useState(true);
  const lastScroll = useRef(0);
  const groups = byTask(output.chunks);
  const insight = !single && !raw && output.insight;
  const blank = !groups.length && !previews.length && !output.missing;
  const showStatus = blank && (!insight || status === "complete");
  useLayoutEffect(() => {
    const region = pane.current;
    if (!region || !pinned) return;
    region.scrollTop = region.scrollHeight;
    lastScroll.current = region.scrollTop;
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (region.scrollHeight - region.clientHeight - region.scrollTop < 1) return;
      region.scrollTo({ top: region.scrollHeight, behavior: scrollBehavior() });
    });
    observer.observe(region);
    observer.observe(region.firstElementChild!);
    return () => observer.disconnect();
  }, [pinned]);
  return <div className={styles.feed} data-pinned={pinned} data-view={raw ? "raw" : "activity"}>
    <div ref={pane} className={styles.scroll} role="region" aria-label={t(raw ? "output" : "activity")} tabIndex={0}
      onScroll={({ currentTarget: el }) => {
        if (el.scrollHeight - el.clientHeight - el.scrollTop < 12) pin(true);
        else if (el.scrollTop < lastScroll.current) pin(false);
        lastScroll.current = el.scrollTop;
      }}>
      <div className={styles.entries}>
        {flow && !raw && <div className={styles.request}>
          <span>MR #{flow.changeNumber}</span>
          <span className={styles.commit} title={flow.headCommit}>
            <GitCommitHorizontal aria-hidden /><code>{flow.headCommit.slice(0, 12)}</code>
          </span>
        </div>}
        {output.missing && <p className={styles.notice}>{t("missing")}</p>}
        {output.trimmed && <p className={styles.notice}>{t("window")}</p>}
        {insight && <Insight insight={insight} />}
        {showStatus && <div className={styles.placeholder}>
          <SquareTerminal aria-hidden />
          {t(status === "complete" ? "empty" : status === "streaming" ? "waiting" : status)}
        </div>}
        {groups.map(batch => <TaskOutput key={batch.task} batch={batch} single={single} />)}
        {previews.map(preview => <TaskOutput key={preview.node.task + "/" + preview.node.attempt} preview={preview} single={single} />)}
      </div>
    </div>
    {!pinned && <Button size="small" variant="secondary" className={styles.latest} onClick={() => {
      const region = pane.current;
      if (!region) return;
      region.focus({ preventScroll: true });
      region.scrollTo({ top: region.scrollHeight, behavior: scrollBehavior() });
    }}><ArrowDown aria-hidden />{t("latest")}</Button>}
  </div>;
}

function StreamControl({ status, following, toggle, scope }: Pick<ReturnType<typeof useLogStream>, "status" | "following" | "toggle"> &
  { scope?: boolean }) {
  const t = useTranslations("PipelineConsole.stream");
  const label = t(following ? "pause" : status === "interrupted" ? "retry" : "resume");
  return <>
    <div role="status" className={styles.state} data-status={status}>
      {status === "loading" ? <Spinner /> : <span className={styles.dot} aria-hidden />}
      {t(status)}
    </div>
    {scope && status !== "complete" && <span className={styles.scope}>{t("scope")}</span>}
    {status !== "complete" && <Button variant="secondary" size="small" aria-label={label} title={label}
      data-action={following ? "pause-log" : "resume-log"} onClick={toggle}>
      {following ? <Pause aria-hidden /> : <Play aria-hidden />}
      <span>{label}</span>
    </Button>}
  </>;
}

type NodeProps = { node: LogNode; runId: string; reader: Reader; close(): void; onExpired(): void };

// A different attempt must start with an empty terminal and its own archive cursor.
export function NodeLogPanel(props: NodeProps) {
  const locale = useLocale();
  return <NodeStream key={[props.runId, props.node.task, props.node.attempt, locale].join("/")} {...props} />;
}

function NodeStream({ node, runId, reader, close, onExpired }: NodeProps) {
  const t = useTranslations("PipelineConsole.stream");
  const name = useTranslations("TaskMarket.names");
  const stream = useLogStream(reader, runId, onExpired, node);
  const panel = useRef<HTMLDivElement>(null);
  const [raw, setRaw] = useState(false);
  const ready = !!stream.output.insight || stream.status === "denied" || stream.status === "interrupted";
  useLayoutEffect(() => {
    if (ready) panel.current?.scrollIntoView?.({ block: "nearest", behavior: scrollBehavior() });
  }, [ready]);
  return <div ref={panel} className={styles.panel} data-node-stream={node.task} data-attempt={node.attempt} data-log-stream={stream.status}>
    <div className={styles.row}>
      <h3 className={styles.nodeName}><SquareTerminal aria-hidden />{name(node.task)} · {t("attempt", { attempt: node.attempt })}</h3>
      <div className={styles.controls}>
        {stream.status !== "denied" && <>
          <StreamControl {...stream} />
          <ViewSwitch compact raw={raw} toggle={() => setRaw(!raw)} />
        </>}
        <Button iconOnly size="small" variant="ghost" data-action="close-log" aria-label={t("closeNode")} title={t("closeNode")}
          onClick={close}><X aria-hidden /></Button>
      </div>
    </div>
    {stream.status === "denied" ? <Alert status="warning">{t("denied")}</Alert> : <LogFeed {...stream} raw={raw} />}
  </div>;
}

export default function RunLogDialog({ flow, reader, close, onExpired }: {
  flow: ChangeFlow; reader: Reader; close(): void; onExpired(): void;
}) {
  const t = useTranslations("PipelineConsole");
  const stream = useLogStream(reader, flow.runId, onExpired);
  const active = stream.status !== "denied";
  const [raw, setRaw] = useState(false);
  return <div className={styles.dialog}>
    <Dialog open size="wide" title={t("logs") + " · #" + flow.changeNumber} closeLabel={t("stream.close")} onClose={close}
      headerActions={active && <ViewSwitch raw={raw} toggle={() => setRaw(!raw)} />}
      footer={active && <div className={styles.footer}><StreamControl {...stream} scope /></div>}>
      <div className={styles.panel} data-log-stream={stream.status}>
        {active ? <LogFeed {...stream} raw={raw} flow={flow} /> : <Alert status="warning">{t("stream.denied")}</Alert>}
      </div>
    </Dialog>
  </div>;
}
