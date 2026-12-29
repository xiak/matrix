"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ArrowDown, Pause, Play, SquareTerminal, X } from "lucide-react";
import { Alert, Button, Dialog, Spinner } from "@ui/xiak";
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

function useLogStream(reader: Reader, run: string, onExpired: () => void, node?: LogNode) {
  const locale = useLocale();
  const [status, setStatus] = useState<Status>("loading");
  const [output, setOutput] = useState(empty);
  const [previews, setPreviews] = useState<LogPreview[]>([]);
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
      setPreviews(live);
      expirations = live.map(p => setTimeout(() => {
        setPreviews(current => current.filter(item => item !== p));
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

function RawOutput({ output, previews, status, showInsight }: Pick<ReturnType<typeof useLogStream>, "output" | "previews" | "status"> &
  { showInsight?(): void }) {
  const t = useTranslations("PipelineConsole.stream");
  const pane = useRef<HTMLDivElement>(null);
  const [pinned, pin] = useState(true);
  useLayoutEffect(() => {
    const node = pane.current;
    if (node && pinned) node.scrollTop = node.scrollHeight;
  }, [output.chunks, previews, pinned]);
  return <section className={styles.raw}>
    {(showInsight || !pinned) && <div className={styles.row}>
      {showInsight && <h3>{t("output")}</h3>}
      {showInsight && output.insight && <Button className={styles.jump} size="small" variant="ghost"
        onClick={showInsight}>{t("insight")}<ArrowDown aria-hidden /></Button>}
      {!pinned && <Button size="small" variant="ghost" onClick={() => pin(true)}><ArrowDown aria-hidden />{t("latest")}</Button>}
    </div>}
    {output.missing && <p>{t("missing")}</p>}
    {output.trimmed && <p>{t("window")}</p>}
    <div ref={pane} className={styles.terminal} role="region" aria-label={t("output")} tabIndex={0}
      onScroll={({ currentTarget: n }) => pin(n.scrollHeight - n.clientHeight - n.scrollTop < 12)}>
      {!output.chunks.length && !previews.length && !output.missing && status === "complete" && <p>{t("empty")}</p>}
      {output.chunks.map(chunk => <div key={chunk.sequence} data-log-sequence={chunk.sequence} data-log-step={chunk.step.kind}
        data-log-node-sequence={chunk.nodeSequence}>
        <span>#{chunk.sequence} · {chunk.step.kind}{chunk.nodeSequence !== undefined &&
          " · " + t("nodeChunk", { sequence: chunk.nodeSequence })}</span>
        <pre>{chunk.content}</pre>
      </div>)}
      {previews.map(({ node, content, observedAt }) => <div key={node.task} data-log-preview={node.task} data-attempt={node.attempt}>
        <span>{node.task} · {t("attempt", { attempt: node.attempt })} · <time dateTime={observedAt}>{observedAt.slice(11, 19)} UTC</time></span>
        <p>{t("preview")}</p>
        <pre>{content}</pre>
      </div>)}
    </div>
  </section>;
}

function StreamControl({ status, following, toggle }: Pick<ReturnType<typeof useLogStream>, "status" | "following" | "toggle">) {
  const t = useTranslations("PipelineConsole.stream");
  return <>
    <div role="status" className={styles.state}>
      {status === "loading" && <Spinner />}
      {t(status)}
    </div>
    {status !== "complete" && <Button variant="secondary" size="small" data-action={following ? "pause-log" : "resume-log"} onClick={toggle}>
      {following ? <Pause aria-hidden /> : <Play aria-hidden />}
      {t(following ? "pause" : status === "interrupted" ? "retry" : "resume")}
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
  useLayoutEffect(() => { panel.current?.scrollIntoView?.({ block: "nearest" }); }, []);
  return <div ref={panel} className={styles.panel} data-node-stream={node.task} data-attempt={node.attempt} data-log-stream={stream.status}>
    <div className={styles.row}>
      <h3 className={styles.state}><SquareTerminal aria-hidden />{name(node.task)} · {t("attempt", { attempt: node.attempt })}</h3>
      <div className={styles.controls}>
        {stream.status !== "denied" && <StreamControl {...stream} />}
        <Button iconOnly size="small" variant="ghost" data-action="close-log" aria-label={t("closeNode")} title={t("closeNode")}
          onClick={close}><X aria-hidden /></Button>
      </div>
    </div>
    {stream.status === "denied" ? <Alert status="warning">{t("denied")}</Alert> : <RawOutput {...stream} />}
  </div>;
}

export default function RunLogDialog({ flow, reader, close, onExpired }: {
  flow: ChangeFlow; reader: Reader; close(): void; onExpired(): void;
}) {
  const t = useTranslations("PipelineConsole");
  const stream = useLogStream(reader, flow.runId, onExpired);
  const { output, status } = stream;
  const { insight } = output;
  const heading = useRef<HTMLHeadingElement>(null);
  return <Dialog open size="wide" title={t("logs") + " · #" + flow.changeNumber} closeLabel={t("stream.close")} onClose={close}
    footer={<Button data-action="close-log" variant="secondary" onClick={close}>{t("stream.close")}</Button>}>
    <div className={styles.panel} data-log-stream={status}>
      {status === "denied" ? <Alert status="warning">{t("stream.denied")}</Alert> : <>
        <div className={styles.row}><StreamControl {...stream} /></div>
        <p>{t("stream.scope")} · <code>{flow.headCommit.slice(0, 12)}</code></p>
        <div className={styles.columns}>
          <RawOutput {...stream} showInsight={() => {
            heading.current?.focus({ preventScroll: true });
            heading.current?.scrollIntoView({ block: "start" });
          }} />
          <section className={styles.insight}>
            <div className={styles.row}><h3 ref={heading} tabIndex={-1}>{t("stream.insight")}</h3><span>{t("stream.source")}</span></div>
            {insight ? <div data-log-insight={insight.source} data-through-sequence={insight.throughSequence}>
              <MarkdownSummary markdown={insight.markdown} />
              <div className={styles.evidence}>
                {insight.throughSequence > 0 && <span>{t("stream.through", { count: insight.throughSequence })}</span>}
                <time dateTime={insight.observedAt}>{insight.observedAt.slice(0, 19).replace("T", " ")} UTC</time>
              </div>
            </div> : <p>{t("stream.pending")}</p>}
          </section>
        </div>
      </>}
    </div>
  </Dialog>;
}
