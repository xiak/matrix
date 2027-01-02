"use client";

import { lazy, Suspense, type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { CheckCircle2, Circle, CircleDashed, CircleX, GitMerge, GitPullRequest, Inbox, PlayCircle, SkipForward } from "lucide-react";
import { Button, Select, Spinner, Table } from "@ui/xiak";
import { workflowFrame, type PlaybackTrace } from "../domain/workflowExecution";
import type { GitLabWeb } from "../repositories/repositoryBindings";
import { GitLabLink } from "./GitLabLink";
import { UtcTimestamp } from "./DirectoryTable";
import graphStyles from "./PipelineRun.module.css";
import styles from "./DevelopmentTasks.module.css";

const JobGraph = lazy(() => import("./PipelineJobGraph").then(m => ({ default: m.PipelineJobGraph })));
export type Playback = { instance: string; node: string; through?: number };
type Frame = NonNullable<ReturnType<typeof workflowFrame>>;

function Graph({ trace, frame, selected, pick }: {
  trace: PlaybackTrace; frame: Frame; selected: string; pick(id: string): void;
}) {
  const t = useTranslations("DevelopmentTasks");
  const host = useRef<HTMLDivElement>(null);
  const [wide, expand] = useState(false);
  const { stages, nodes } = trace.graph;
  useLayoutEffect(() => {
    if (!host.current || typeof ResizeObserver === "undefined") return;
    const el = host.current;
    const measure = () => expand(el.clientWidth >= Math.max(600, stages.length * 146));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [stages.length]);
  const columns = stages.map(stage => ({
    name: stage.name,
    jobs: nodes.filter(n => n.stageId === stage.id).map(node => {
      const state = frame.steps.get(node.id)!.state;
      const mark = state === "SUCCEEDED" ? "passed" : state === "FAILED" || state === "BLOCKED" ? "failed" :
        state === "RUNNING" ? "active" : state === "READY" ? "waiting" : "blocked";
      const Icon = mark === "passed" ? CheckCircle2 : mark === "failed" ? CircleX :
        state === "RUNNING" ? PlayCircle : state === "SKIPPED" ? SkipForward : state === "READY" ? Circle : CircleDashed;
      const label = [stage.name, node.name, node.id, t(state)].join(" · ");
      const id = "step-" + node.id;
      return { id, after: node.needs.map(value => "step-" + value), state: mark,
        content: <button type="button" className={styles.stepNode} aria-pressed={node.id === selected}
          title={label} aria-label={label} data-step-node={node.id} data-state={state} data-job={id} onClick={() => pick(node.id)}>
          <Icon aria-hidden data-tone={mark} /><span>{node.name}</span><small>{t(state)}</small>
        </button> };
    })
  }));
  return <div ref={host} className={graphStyles.root} data-small-graph={columns.every(c => c.jobs.length <= 2) || undefined}>
    {wide ? <Suspense fallback={<Spinner />}>
      <JobGraph columns={columns} dense={false} hidden={false} directTo={"step-" + selected} graphLabel={t("playback.graph")} />
    </Suspense> : <div className={styles.stepList}>
      {columns.map(column => <section key={column.name}>
        <strong>{column.name}</strong>
        {column.jobs.map(job => <div key={job.id}>{job.content}</div>)}
      </section>)}
    </div>}
  </div>;
}

export function TaskWorkflow({ trace, cursor, change, site, execution }: {
  trace: PlaybackTrace; cursor: Playback; change(cursor: Playback): void; site?: GitLabWeb;
  execution?: { jira: boolean; run(pipelineId: string, runId: string, inputDigest: string): ReactNode };
}) {
  const t = useTranslations("DevelopmentTasks");
  const label = useTranslations("DevelopmentTasks.playback");
  const blockers = useTranslations("CheckIssue.blocked");
  const { graph, events, start } = trace;
  const step = cursor.through ?? events.length;
  const frame = workflowFrame(trace, step)!;
  const latest = step === events.length;
  const find = (id: string) => graph.nodes.find(n => n.id === id)!;
  const selected = find(cursor.node);
  const state = frame.steps.get(selected.id)!;
  const pipeline = selected.kind === "PIPELINE" && selected.pipelineId;
  const pin = pipeline && start.targets[pipeline];
  const trigger = start.trigger;
  const many = graph.nodes.length > 1;
  function seek(index: number) {
    change({ instance: start.id, through: index === events.length ? undefined : index,
      node: events[index - 1]?.nodeId ?? graph.nodes.find(n => !n.needs.length)!.id });
  }
  const pick = (node: string) => change({ ...cursor, node });
  const entries = [{ text: label(execution?.jira ? "jira" : "trigger"), at: start.at, node: "", Icon: execution?.jira ? Inbox : GitPullRequest }, ...events.map(e => ({
    at: e.recordedAt, node: e.nodeId, text: label(e.kind),
    Icon: e.kind === "PIPELINE_INVOKED" ? PlayCircle : e.kind === "INVOCATION_BLOCKED" ? CircleX : Inbox
  }))];
  const current = entries[step]!;
  const day = start.at.slice(0, 10);
  const sameDay = entries.length <= 4 && entries.every(e => e.at.startsWith(day));
  return <section className={styles.replay} aria-label={label("graph")} data-workflow-playback={start.id}
    data-version={trace.version} data-state={frame.state}>
    <div className={styles.replayHeading}>
      <div className={styles.inline}>
        <strong>{label(latest ? "current" : "past")}</strong>
        <span>{t(frame.state)}</span>
        <span>{label("position", { index: step + 1, total: entries.length })}</span>
        {sameDay && <span>{day} UTC</span>}
      </div>
      <details className={styles.source}>
        <summary>{label("snapshot", { version: trace.version, revision: start.revision })}</summary>
        <div className={styles.inline}>
          {t("flow")} <Table.Identifier value={start.workflowId} />
          {label("digest")} <Table.Identifier value={start.digest} />
          {trigger && <><GitLabLink site={site} binding={trigger.repositoryBindingId} target={{ kind: "commit", sha: trigger.change.trustedBaseCommit }}>
            {label("base")}
          </GitLabLink>
          <Table.Identifier value={trigger.change.trustedBaseCommit} /></>}
        </div>
      </details>
    </div>
    {entries.length <= 4 ? <div className={styles.trail} role="group" aria-label={label("history")}>
      {entries.map((event, index) => <button type="button" key={index} aria-pressed={step === index}
        data-workflow-step={index} onClick={() => seek(index)}>
        <event.Icon aria-hidden />
        <span><strong>{event.text}</strong>{many && event.node && <bdi>{find(event.node).name} · {event.node}</bdi>}
          {sameDay ? <time dateTime={event.at} title={event.at}>{event.at.slice(11, 19)}</time> :
            <UtcTimestamp value={event.at} />}</span>
      </button>)}
    </div> : <div className={styles.journal}>
      <Button size="small" variant="secondary" data-action="previous-event" disabled={!step} onClick={() => seek(step - 1)}>{label("previous")}</Button>
      <Select name="workflow-event" aria-label={label("history")} options={entries.map((e,i) => ({
        value: String(i), label: [String(i + 1), e.text, e.node && find(e.node).name, e.node].filter(Boolean).join(" · ")
      }))} value={String(step)} onValueChange={value => seek(Number(value))} />
      <Button size="small" variant="secondary" data-action="next-event" disabled={latest} onClick={() => seek(step + 1)}>{label("next")}</Button>
      <Button size="small" variant="ghost" data-action="latest-event" disabled={latest} onClick={() => seek(events.length)}>{label("current")}</Button>
      <UtcTimestamp value={current.at} />
    </div>}
    {many && <Graph trace={trace} frame={frame} selected={selected.id} pick={pick} />}
    <div className={styles.inline} data-step-state={state.state} aria-live="polite">
      {selected.kind === "JOIN" && <GitMerge aria-hidden />}
      <span>{graph.stages.find(stage => stage.id === selected.stageId)!.name}</span>
      {(execution || !latest || !pipeline) && <><strong>{selected.name}</strong><bdi>{selected.id}</bdi><span>{t(state.state)}</span></>}
      {pin && selected.kind === "PIPELINE" && <details key={selected.id} className={styles.source} data-pipeline-revision={pin.revision}>
        <summary>{label("pipeline", { revision: pin.revision })} · {label(selected.pipelineRevision ? "byDefinition" : "atStart")}</summary>
        <div className={styles.inline}>
          <bdi>{selected.pipelineId}</bdi>
          <Table.Identifier value={pin.id} />
          {label("pipelineDigest")} <Table.Identifier value={pin.contentDigest} />
        </div>
      </details>}
      {(execution || !latest) && state.runId && <Table.Identifier value={state.runId} />}
      {execution && selected.kind === "JIRA_TRANSITION" && <span>{label("target", { status: selected.targetStatus })}</span>}
      {execution && state.reason && <span>{state.reason === "VERIFY_JIRA" || state.reason === "JIRA_MOVE_UNAVAILABLE" ?
        label(state.reason) : blockers(state.reason)}</span>}
    </div>
    {selected.needs.length > 0 && <div className={styles.inline}>
      {label("needs")}
      {selected.needs.map(parent => <Button key={parent} size="small" variant="secondary" data-step-needs={parent}
        onClick={() => pick(parent)}>{find(parent).name} · {parent} · {t(frame.steps.get(parent)!.state)}</Button>)}
    </div>}
    {latest && pipeline && state.runId && state.inputDigest && execution?.run(pipeline, state.runId, state.inputDigest)}
    {!latest && <small>{label("historical")}</small>}
  </section>;
}
