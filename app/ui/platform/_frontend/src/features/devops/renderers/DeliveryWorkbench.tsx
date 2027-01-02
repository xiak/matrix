"use client";

import { lazy, Suspense, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useLocale, useTranslations } from "next-intl";
import {
  CheckCircle2, CircleDashed, CircleX, Clock3, Files, GitCommitHorizontal, GitPullRequest, History, LockKeyhole,
  Minus, Radio, RotateCcw, SquareTerminal
} from "lucide-react";
import { Alert, Badge, Button, Dialog, EmptyState, ExpandableFilters, FormActions, Spinner, Table, TableToolbar } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { useProjectRead } from "./useProjectRead";
import { needsCheckIssue, type ChangeEvidence, type ChangeFlow, type CheckIssue, type deliveryClient, type Timeline } from "../repositories/delivery";
import { GitLabLink } from "./GitLabLink";
import type { ChangeSelection } from "./changeNavigation";
import styles from "./DeliveryWorkbench.module.css";

type Delivery = Timeline["deliveries"][number];
const RunLogDialog = lazy(() => import("./RunLogDialog"));
type Stage = ChangeFlow["stages"][number];
type Props = {
  entry?: ChangeSelection;
  timeline: Timeline;
  pending: boolean;
  onRollback: (runId: string) => void;
  inspectRun(flow: ChangeFlow): void;
  readLog: ReturnType<typeof deliveryClient>["log"];
  readIssue?(flow: ChangeFlow, signal: AbortSignal): Promise<CheckIssue>;
  onExpired: () => void;
};

const stageIcons = { SUCCEEDED: CheckCircle2, RUNNING: CircleDashed, FAILED: CircleX, CANCELLED: Minus,
  WAITING: Clock3, SKIPPED: Minus, BLOCKED: LockKeyhole };

function statusOf(flow: ChangeFlow, item?: Delivery) {
  switch (flow.reason) {
    case "REPLAY_ONLY": case "REVISION_CHANGED": case "NOT_ENROLLED": case "AWAITING_MERGE": case "JOINT_RELEASE_PENDING":
    case "PUBLICATION_AUTHORIZATION_REQUIRED":
    case "EXECUTOR_PAUSED": case "EXECUTOR_OFFLINE": case "EXECUTOR_NOT_READY": case "ROLLBACK_REQUESTED":
      return flow.reason;
    default: return item?.phase ?? flow.checkState;
  }
}

export function CheckIssueNotice({ issue }: { issue: CheckIssue }) {
  const t = useTranslations("CheckIssue");
  const timing = useTranslations("ChangeTiming");
  const code = issue.mergeConflict ? "MERGE_CONFLICT" : issue.reason;
  return <div className={styles.issue} data-check-issue={code} data-check-stage={issue.stage}>
    <span>{timing(`stage.${issue.stage}`)} · <b>{t(`title.${code}`)}</b></span>
    <span>{t(`action.${code}`)}</span>
  </div>;
}

// Workbench visibility grants no access to the underlying project check.
// Only the selected run may request a cause, independently of the log.
function RunIssue({ flow, read, onExpired }: {
  flow: ChangeFlow; read: NonNullable<Props["readIssue"]>; onExpired(): void;
}) {
  const changes = useTranslations("ProjectChanges");
  const request = useMemo(() => (signal: AbortSignal) => read(flow, signal), [read, flow]);
  const result = useProjectRead(request, onExpired);
  if (!result) return <div role="status" className={styles.reason}><Spinner /> {changes("issueLoading")}</div>;
  if (!result.data) return <Alert status="warning">{changes(result.error === "changed" ? "changed" :
    result.error === "denied" ? "issueDenied" : "issueUnavailable")}</Alert>;
  return <CheckIssueNotice issue={result.data} />;
}

export function Outcome({ value }: { value: ReturnType<typeof statusOf> }) {
  const t = useTranslations("PipelineConsole");
  const tone = ["SUCCEEDED", "PUBLISHED", "DEPLOYED"].includes(value) ? "success" :
    value.endsWith("FAILED") ? "danger" :
    ["CANCELLED", "SUPERSEDED", "REPLAY_ONLY", "NOT_ENROLLED"].includes(value) ? "neutral" :
    value.startsWith("EXECUTOR_") || value === "PUBLICATION_AUTHORIZATION_REQUIRED" ||
      ["ROLLED_BACK", "MANUAL_INTERVENTION", "REVISION_CHANGED"].includes(value) ? "warning" : "info";
  return <Badge status={tone}>{t(value)}</Badge>;
}

// Labels are local to the visible report or page. Identity and navigation
// always use the full run ID. Filtering must not renumber a loaded group.
export function runMarkers<T extends { runId: string }>(rows: readonly T[], group: (row: T) => string | number) {
  const groups = new Map<string | number, Set<string>>();
  for (const row of rows) {
    const key = group(row);
    if (!groups.has(key)) groups.set(key, new Set());
    groups.get(key)!.add(row.runId);
  }
  const markers = new Map<string, string>();
  for (const ids of groups.values()) {
    if (ids.size < 2) continue;
    const sorted = [...ids].sort();
    sorted.forEach((id, i) => {
      const shared = (length: number) => sorted.some(other => other !== id && other.endsWith(id.slice(-length)));
      // Only nine visible characters fit on the narrowest lane. For longer
      // collisions use letters in full-ID order (up to 64 checks per report).
      const prefix = (i < 26 ? "" : String.fromCharCode(64 + Math.floor(i / 26))) + String.fromCharCode(65 + i % 26);
      const label = shared(9) ? prefix + "·…" + id.slice(prefix.length - 7) : "…" + id.slice(shared(8) ? -9 : -8);
      markers.set(id, label);
    });
  }
  return markers;
}

export function moveSelection(event: KeyboardEvent<HTMLElement>, select?: ((index: number) => void) | "focus") {
  const buttons = Array.from(event.currentTarget.querySelectorAll("button"));
  const index = buttons.findIndex((button) => button === event.target);
  if (index === -1 || event.altKey || event.ctrlKey || event.metaKey) return;
  let next: number;
  switch (event.key) {
    case "ArrowDown": case "ArrowRight": next = index + 1; break;
    case "ArrowUp": case "ArrowLeft": next = index - 1; break;
    case "Home": next = 0; break;
    case "End": next = buttons.length - 1; break;
    default: return;
  }
  event.preventDefault();
  const button = buttons[next];
  button?.focus();
  if (select === "focus") return;
  if (button && select) select(next);
  else button?.click();
}

export function DeliveryWorkbench(props: Props) {
  const toolbar = useTableToolbarLabels();
  const changes = useTranslations("ProjectChanges");
  const { flows, deliveries, enrollment } = props.timeline;
  const t = useTranslations("PipelineConsole");
  const locale = useLocale();
  const searchRef = useRef<HTMLInputElement | HTMLButtonElement>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ReturnType<typeof statusOf> | "">("");
  const [selection, setSelection] = useState(props.entry?.runId ?? flows[0]?.runId);
  const list = useRef<HTMLOListElement>(null);
  const rows = useMemo(() => {
    const byRun = new Map(deliveries.map(delivery => [delivery.candidate.runId, delivery]));
    return flows.map(flow => {
      const item = byRun.get(flow.runId);
      return { flow, item, status: statusOf(flow, item) };
    });
  }, [flows, deliveries]);
  const markers = runMarkers(flows, flow => flow.changeNumber);
  const statuses = new Set(rows.map((row) => row.status));
  if (filter) statuses.add(filter);
  const search = query.trim().toLowerCase();
  const matches = rows.filter(({ flow, item, status }) => (!filter || filter === status) &&
    (!search || [`mr #${flow.changeNumber}`, flow.runId, flow.headCommit, item?.candidate.mergeCommit,
      item?.artifact?.manifestDigest, item?.build?.sourceDigest, item?.build?.binaryDigest, item?.build?.manifestDigest,
      item?.build?.toolchain].some((key) => key?.toLowerCase().includes(search))));
  const selected = matches.find(({ flow }) => flow.runId === selection);
  const currentId = selected?.flow.runId;
  useLayoutEffect(() => {
    // Filtering or a newer run can move the selected row outside the list.
    // Scroll the list only, leaving the page and keyboard focus where they are.
    const container = list.current;
    const button = container?.querySelector('[aria-pressed="true"]');
    if (!container || !button) return;
    const bounds = container.getBoundingClientRect();
    const row = button.getBoundingClientRect();
    if (row.top < bounds.top) container.scrollTop += row.top - bounds.top;
    else if (row.bottom > bounds.bottom) container.scrollTop += row.bottom - bounds.bottom;
  }, [currentId, flows, filter, search]);
  // Keep the selection and filters while retiring every visible receipt and log.
  if (props.entry && props.pending) return null;
  if (!flows.length) return <EmptyState compact title={selection ? changes("unselected") : t("noRuns")} icon={<GitPullRequest />}
    description={selection ? changes("choose") : t(enrollment ? "awaitChange" : "disabled")} />;

  return <section className={styles.board} aria-label={t("workbench")}>
    <TableToolbar variant="plain" className={styles.queryBar}
      expandableSearch={{ name: "flow-search", label: t("search"), value: query, onChange: setQuery, labels: toolbar, focusRef: searchRef }}
      pageActions={<ExpandableFilters label={toolbar.filters} filter={{ id: "status", label: t("filterStatus"), value: filter, defaultValue: "",
        onChange: value => setFilter(value as typeof filter),
        options: [{ value: "", label: t("allStates") }, ...[...statuses].map(status => ({ value: status, label: t(status) }))] }} />}
      status={<span className={styles.caption}>
        <GitPullRequest aria-hidden /><strong>{t("changes")}</strong>
        <span>{matches.length} / {flows.length}</span>
      </span>} />
    {matches.length > 0 ? <div className={styles.split}>
      <ol ref={list} className={styles.runs} aria-label={t("changes")} onKeyDown={moveSelection}>
        {matches.map(({ flow, status }, index) => {
          const active = flow.runId === currentId;
          const marker = markers.get(flow.runId);
          return <li key={flow.runId}>
            <Button variant="ghost" className={styles.row} aria-pressed={active} data-run-id={flow.runId}
              aria-label={`MR #${flow.changeNumber} · ${t(status)} · ${flow.headCommit.slice(0, 8)} · ${marker ?? flow.runId.slice(-8)}`}
              tabIndex={active || (!currentId && index === 0) ? 0 : -1} onClick={() => setSelection(flow.runId)}>
              <span><strong><GitPullRequest aria-hidden />MR #{flow.changeNumber}</strong><Outcome value={status} /></span>
              {marker && <span><code title={flow.runId} data-workflow-run={flow.runId}>{marker}</code></span>}
              <span><code title={flow.headCommit}>{flow.headCommit.slice(0, 8)}</code>
                <time dateTime={flow.updatedAt}>{new Date(flow.updatedAt).toLocaleString(locale,
                  { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}</time></span>
            </Button>
          </li>;
        })}
      </ol>
      {selected ? <RunDetails key={selected.flow.runId} {...props} {...selected} marker={markers.get(selected.flow.runId)} /> :
        <EmptyState compact title={changes("unselected")} description={changes("choose")} />}
    </div> : <EmptyState compact title={t("noMatches")} action={<Button variant="ghost"
      onClick={() => { setQuery(""); setFilter(""); searchRef.current?.focus(); }}>{toolbar.resetQuery}</Button>} />}
  </section>;
}

function focusStage(flow: ChangeFlow) {
  if (flow.reason === "PUBLICATION_AUTHORIZATION_REQUIRED") return "PUBLISH";
  if (flow.stages.some((stage) => stage.key === "ROLLBACK" && stage.state !== "SKIPPED")) return "ROLLBACK";
  if (flow.stages.some((stage) => stage.key === "MERGE" && stage.state === "BLOCKED")) return "CHECK";
  return flow.stages.find((stage) => !["SUCCEEDED", "SKIPPED"].includes(stage.state))?.key ??
    flow.stages.slice().reverse().find((stage) => stage.state === "SUCCEEDED")?.key ?? "CHECK";
}

type ProjectReview = {
  evidence: ChangeEvidence; stage?: Stage["key"]; gitLabScope?: boolean;
  inlineStage?: boolean;
  choose?: (stage: Stage["key"]) => void;
  openPipeline?: () => void;
  restorePipeline?(button: HTMLButtonElement, runId: string): void;
  restoreRelated?(button: HTMLButtonElement, runId: string): void;
  related?: () => void;
  changeActions?: ReactNode;
};
type DetailProps = { marker?: string } & Pick<Props, "readLog" | "onExpired" | "pending"> & (
  | (Pick<Props, "timeline" | "entry" | "onRollback" | "inspectRun" | "readIssue"> & { flow: ChangeFlow; item?: Delivery; review?: never })
  | { review: ProjectReview; timeline?: never; entry?: never; onRollback?: never }
);

function BuildEvidence({ build }: { build: NonNullable<Delivery["build"]> }) {
  const t = useTranslations("SupplyChain");
  const fields = [
    ["source", build.sourceDigest], ["binary", build.binaryDigest], ["manifest", build.manifestDigest], ["toolchain", build.toolchain]
  ] as const;
  return <dl className={styles.buildDigests} data-build-evidence="BUILT">
    {fields.map(([key, value]) => <div key={key}>
      <dt>{t(key)}</dt><dd><Table.Identifier value={value} /></dd>
    </div>)}
  </dl>;
}

export function RunDetails(props: DetailProps) {
  const { timeline, pending, onRollback, readLog, onExpired, review, entry } = props;
  const { flow, item } = props.review ? { flow: props.review.evidence.flow, item: props.review.evidence.delivery } : props;
  const status = statusOf(flow, item);
  const changes = useTranslations("ProjectChanges");
  const timing = useTranslations("ChangeTiming");
  const detail = useRef<HTMLElement>(null);
  const [drawer, setDrawer] = useState(false);
  const [compact, setCompact] = useState(false);
  const project = Boolean(review);
  const trigger = useRef<HTMLButtonElement>(null);
  const compactWidth = 800;
  useLayoutEffect(() => {
    if (!review?.openPipeline || !trigger.current) return;
    // The narrow layout replaces inline evidence with a closed dialog.
    const width = detail.current?.clientWidth;
    if (!compact && width && width < compactWidth && typeof ResizeObserver !== "undefined") return;
    review.restorePipeline?.(trigger.current, flow.runId);
  }, [review, compact, flow.runId]);
  useLayoutEffect(() => {
    const root = detail.current;
    if (!project || review?.inlineStage || !root || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([box]) => {
      if (!box) return;
      const narrow = box.contentRect.width < compactWidth;
      setCompact(narrow);
      if (!narrow) setDrawer(false);
    });
    observer.observe(root);
    return () => observer.disconnect();
  }, [project, review?.inlineStage]);
  const t = useTranslations("PipelineConsole");
  const locale = useLocale();
  const date = (value: string) => new Date(value).toLocaleString(locale, { dateStyle: "medium", timeStyle: "medium" });
  const [choice, setChoice] = useState<Stage["key"] | undefined>(entry?.runId === flow.runId ? entry.stage : undefined);
  const active = review?.stage ?? choice ?? focusStage(flow);
  const select = review?.choose ?? setChoice;
  const target = review ? review.evidence.target : timeline?.enrollment?.target;
  // The latest delivery's handoff is replaced on rollback. Keep both receipts distinct.
  const deployment = flow.history.slice().reverse().find(({ phase }) => phase.startsWith("DEPLOY"));
  const rollback = flow.history.slice().reverse().find(({ phase }) => phase.startsWith("ROLL"));
  const receipt = active === "DEPLOY" ? deployment : active === "ROLLBACK" ? rollback : undefined;
  const handoff = receipt?.handoff;
  const fromGeneration = active === "ROLLBACK" ? deployment?.handoff?.generation : handoff?.sourceGeneration;
  const artifact = item?.artifact;
  const observed = {
    CHECK: flow.completedAt,
    PUBLISH: flow.history.find(({ phase }) => phase === "PUBLISHED")?.observedAt,
    DEPLOY: deployment?.observedAt,
    ROLLBACK: rollback?.observedAt
  };
  const isLatest = item && item === timeline?.deliveries[0];
  const evidence = <>
    <div className={styles.inspect} data-step={active}>
      <div className={styles.caption}><Files aria-hidden /><strong>{t(`stage.${active}`)}</strong>
        <span>{t(`stageState.${flow.stages.find(({ key }) => key === active)!.state}`)}</span>
      </div>
      <dl className={styles.facts}>
        {active === "CHECK" && <>
          <dt>{t("checks")}</dt><dd>{t(flow.checkState)}</dd>
          <dt>{t("started")}</dt><dd>{date(flow.startedAt)}</dd>
          {flow.completedAt && <><dt>{t("checkCompleted")}</dt><dd>{date(flow.completedAt)}</dd></>}
        </>}
        {active === "MERGE" && item && <><dt>{t("merge")}</dt><dd><code>{item.candidate.mergeCommit}</code></dd></>}
        {active === "BUILD" && item && <>
          <dt>{t("merge")}</dt><dd><code>{item.candidate.mergeCommit}</code></dd>
          <dt>{t("buildAttempts")}</dt><dd>{t("attempt", { count: item.attempt })}</dd>
        </>}
        {active === "PUBLISH" && artifact && <>
          <dt>{t("destination")}</dt><dd>{artifact.input.destination.repository}</dd>
          <dt>{t("digest")}</dt><dd><code>{artifact.manifestDigest}</code></dd>
        </>}
        {receipt && handoff && target && <>
          <dt>{t("target")}</dt><dd>{target.applicationId} / {target.deploymentId} / {target.component}</dd>
          <dt>{t("generation")}</dt><dd>{fromGeneration} → {handoff.generation}</dd>
          <dt>{t("observed")}</dt><dd>{t(receipt.phase)} · {date(receipt.observedAt)}</dd>
          {handoff.operationId && <><dt>{t("operation")}</dt><dd>{handoff.operationId}</dd>
            <dt>{t("revision")}</dt><dd>{handoff.applicationRevisionId}</dd></>}
        </>}
      </dl>
      {item?.build && (active === "BUILD" || active === "PUBLISH") && <BuildEvidence build={item.build} />}
      {((active === "MERGE" || active === "BUILD") && !item || active === "PUBLISH" && !artifact && !item?.build && item?.phase !== "PUBLISHING" ||
        (active === "DEPLOY" || active === "ROLLBACK") && !handoff) && <p>{t("noReceipt")}</p>}
    </div>
    {isLatest && onRollback && timeline?.executor && target && item.handoff && artifact && item.version > 0 &&
      ["DEPLOYED", "DEPLOY_FAILED"].includes(item.phase) && (timeline.rollbackRequest ?
        <Badge status="info">{t("rollbackQueued")}</Badge> : !pending &&
        <Rollback key={item.version} handoff={item.handoff} target={target} online={timeline.executor.online}
          confirm={() => onRollback(flow.runId)} />)}
    <div className={styles.tools}>
      <details className={styles.trace}>
        <summary>{t("identifiers")}</summary>
        <dl className={styles.facts}>
          <dt>{t("run")}</dt><dd><code>{flow.runId}</code></dd>
          {flow.replayOfRunId && <><dt>{t("sourceRun")}</dt><dd><code>{flow.replayOfRunId}</code></dd></>}
          {review && <>
            <dt>{changes("binding")}</dt><dd><code>{review.evidence.repositoryBindingId}</code></dd>
            <dt>{changes("input")}</dt><dd><code>{review.evidence.inputDigest}</code></dd>
          </>}
          <dt>{t("head")}</dt><dd><code>{flow.headCommit}</code></dd>
          <dt>{t("pipelineRevision")}</dt><dd><code>{flow.revisionDigest}</code></dd>
          {artifact && <><dt>{t("version")}</dt><dd><code>{artifact.id}</code></dd></>}
        </dl>
      </details>
      {!pending && !review?.inlineStage && <RunLog key={flow.runId + locale} flow={flow} readLog={readLog} onExpired={onExpired} />}
    </div>
    {review?.openPipeline && <Button ref={trigger} data-action="open-pipeline" size="small" variant="secondary"
      onClick={review.openPipeline}>{changes("openPipeline")}</Button>}
  </>;
  if (review?.inlineStage) return <div className={styles.detail} data-flow-id={flow.runId}>{evidence}</div>;
  return <section ref={detail} className={styles.detail} data-flow-id={flow.runId} aria-label={t("runDetails")}
    data-review={review ? compact ? "compact" : "wide" : undefined}>
    <div className={styles.heading}>
      <div className={review?.changeActions ? styles.summary : styles.inline}>
        <strong>MR {review?.gitLabScope ? "!" : "#"}{flow.changeNumber}</strong>
        {props.marker && <code title={flow.runId} data-workflow-run={flow.runId}>{props.marker}</code>}
        {review && !item && status === flow.checkState && <span>{changes("check")}</span>}
        <Outcome value={status} />
        <code title={flow.headCommit}><GitCommitHorizontal aria-hidden />{flow.headCommit.slice(0, 12)}</code>
        <time dateTime={flow.updatedAt}>{t("updated")} {date(flow.updatedAt)}</time>
      </div>
      {!props.review && <Button data-action="change-timing" size="small" variant="secondary" aria-haspopup="dialog"
        disabled={pending} onClick={() => props.inspectRun(flow)}>{timing("graph")}</Button>}
      {(review?.related || review?.changeActions) && <div className={styles.changeActions}>
        {review.related && <Button ref={button => { if (button) review.restoreRelated?.(button, flow.runId); }}
          data-action="related-requirements" size="small" variant="secondary"
          onClick={review.related}>{changes("related")}</Button>}
        {review.changeActions}
      </div>}
    </div>
    {review?.evidence.issue ? <CheckIssueNotice issue={review.evidence.issue} /> :
      !props.review && props.readIssue && needsCheckIssue(flow.checkState) ?
        !pending && <RunIssue flow={flow} read={props.readIssue} onExpired={onExpired} /> : flow.reason && <p className={styles.reason} role="status"
      data-publication-authorization={flow.reason === "PUBLICATION_AUTHORIZATION_REQUIRED" ? "required" : undefined}>
      {t(`reasons.${flow.reason}`)}
    </p>}
    {item?.phase === "PUBLISHING" && <p className={styles.reason} role="status" data-publication-verification="pending">
      {t("publicationPending")}
    </p>}
    {review && !item && flow.checkState === "SUCCEEDED" && !flow.reason &&
      <p className={styles.reason} role="status">{changes("noMerge")}</p>}
    <ol className={styles.stages} aria-label={t("stages")}
      onKeyDown={(event) => moveSelection(event, (i) => { if (flow.stages[i]) select(flow.stages[i].key); })}>
      {flow.stages.map(({ key, state }) => {
        const Icon = stageIcons[state];
        const at = key === "MERGE" || key === "BUILD" ? undefined : observed[key];
        return <li key={key} data-result={state}>
          <Button variant="ghost" className={styles.stage} data-stage={key} data-state={state}
            aria-label={`${t(`stage.${key}`)} ${t(`stageState.${state}`)}`}
            aria-pressed={active === key} tabIndex={active === key ? 0 : -1} onClick={() => {
              select(key);
              if (review && compact) setDrawer(true);
            }}>
            <strong><Icon aria-hidden />{t(`stage.${key}`)}</strong>
            <span className={styles.node} title={t(`stageState.${state}`)}>
              <Icon aria-hidden />
              {state !== "SUCCEEDED" ? t(`stageState.${state}`) : at ?
                <time dateTime={at} title={date(at)}>{new Date(at).toLocaleTimeString(locale, { hourCycle: "h23" })}</time> :
                key === "BUILD" && item ? t("attemptNumber", { count: item.attempt }) :
                key === "MERGE" && item ? <code title={item.candidate.mergeCommit}>{item.candidate.mergeCommit.slice(0, 7)}</code> :
                t("stageState.SUCCEEDED")}
            </span>
          </Button>
        </li>;
      })}
    </ol>
    {review && compact ? <>
      <Button ref={trigger} variant="secondary" data-action="stage-details" aria-haspopup="dialog"
        onClick={() => setDrawer(true)}>{changes("details")} · {t(`stage.${active}`)}</Button>
      <Dialog title={t(`stage.${active}`)} open={drawer} closeLabel={changes("close")}
        onClose={() => setDrawer(false)}>{evidence}</Dialog>
    </> : review ? <aside className={styles.evidence}>{evidence}</aside> : evidence}
    {flow.history.length > 0 && <div className={styles.receipts}>
      <div className={styles.caption}><History aria-hidden /><strong>{t("history")}</strong></div>
      <ol aria-label={t("history")}>
        {flow.history.map((event) => <li key={event.version} data-version={event.version} data-phase={event.phase}>
          <span>v{event.version}</span><span>{t(event.phase)}</span>
          <span>{t("attemptNumber", { count: event.attempt })}</span>
          <time dateTime={event.observedAt}>{date(event.observedAt)}</time>
        </li>)}
      </ol>
    </div>}
  </section>;
}

function Rollback({ handoff, target, online, confirm }: {
  handoff: NonNullable<Delivery["handoff"]>;
  target: NonNullable<NonNullable<Timeline["enrollment"]>["target"]>;
  online: boolean;
  confirm: () => void;
}) {
  const t = useTranslations("PipelineConsole");
  const [confirming, setConfirming] = useState(false);
  if (!confirming) return <Button variant="secondary" size="small" disabled={!online} onClick={() => setConfirming(true)}>
    <RotateCcw aria-hidden />{t("rollback")}
  </Button>;
  return <div className={styles.restore} role="group" aria-label={t("confirmRollback")}>
    <strong>{target.deploymentId} / {target.component} · {t("generation")} {handoff.generation}</strong>
    <p>{t("previous")} <code>{handoff.previousRevisionId}</code> · {t("generation")} {handoff.sourceGeneration}</p>
    <p>{t("restoreHint")}</p>
    <FormActions layout="inline">
      <Button variant="secondary" onClick={() => setConfirming(false)}>{t("noRollback")}</Button>
      <Button variant="danger" disabled={!online} onClick={confirm}>{t("confirmRollback")}</Button>
    </FormActions>
  </div>;
}

// Log reads have their own permission and lifetime. Unmount on run or identity change.
export function RunArchive({ evidence, fromTask, readLog, onExpired, timingAction, children }: Pick<Props, "readLog" | "onExpired"> & {
  evidence: ChangeEvidence; fromTask?: boolean; timingAction: ReactNode; children: ReactNode;
}) {
  const { flow, gitLab } = evidence;
  return <section className={styles.reason} data-log-run={flow.runId}>
    <div className={styles.logSummary}>
      <Outcome value={flow.checkState} /><GitLabLink site={gitLab} binding={evidence.repositoryBindingId} target={{ kind: "mr", iid: flow.changeNumber }}>!{flow.changeNumber}</GitLabLink>
      {gitLab && <GitLabLink site={gitLab} binding={evidence.repositoryBindingId} target={{ kind: "commit", sha: flow.headCommit }}>
        <code>{flow.headCommit.slice(0, 8)}</code></GitLabLink>}
      {!fromTask && <bdi>{evidence.pipelineId}</bdi>}
      <Table.Identifier value={flow.runId} />
      {timingAction}
    </div>
    {evidence.issue && <CheckIssueNotice issue={evidence.issue} />}
    <RunLog key={flow.runId + (fromTask ? "/task" : "")} initialOpen={fromTask} flow={flow} readLog={readLog} onExpired={onExpired} />
    {children}
  </section>;
}

export function RunLog({ flow, readLog, onExpired, initialOpen }: Pick<Props, "readLog" | "onExpired"> & {
  flow: ChangeFlow; initialOpen?: boolean;
}) {
  const t = useTranslations("PipelineConsole");
  const [page, setPage] = useState<Awaited<ReturnType<typeof readLog.page>>>();
  const [following, follow] = useState(false);
  const [error, setError] = useState<"denied" | "logUnavailable">();
  const [loading, setLoading] = useState(false);
  const active = useRef<AbortController | null>(null);
  // The explicit task action requests the archive for this exact run. A
  // regular change selection still waits for the reader to ask for logs.
  const openArchive = useEffectEvent(() => { void read(0); });
  useEffect(() => {
    const timer = initialOpen ? window.setTimeout(() => openArchive(), 0) : undefined;
    return () => { window.clearTimeout(timer); active.current?.abort(); };
  }, [initialOpen]);
  async function read(cursor: number) {
    const controller = new AbortController();
    active.current = controller;
    setLoading(true);
    const timeout = setTimeout(() => {
      controller.abort();
      setPage(undefined);
      setError("logUnavailable");
      setLoading(false);
    }, 15000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const value = await readLog.page(flow.runId, cursor, controller.signal, cursor ? page?.history : undefined);
      if (!controller.signal.aborted) setPage(value);
    } catch (e) {
      if (controller.signal.aborted) return;
      setPage(undefined);
      if (e instanceof HttpProblem && e.status === 401) { onExpired(); return; }
      setError(e instanceof HttpProblem && [403, 404].includes(e.status) ? "denied" : "logUnavailable");
    } finally {
      clearTimeout(timeout);
      if (!controller.signal.aborted) setLoading(false);
    }
  }
  const open = Boolean(page || loading || error);
  function clearPage() {
    active.current?.abort();
    setPage(undefined);
    setError(undefined);
    setLoading(false);
  }
  return <>
    <div className={styles.log}>
      <Button size="small" variant="ghost" aria-expanded={open} data-action="read-log"
        onClick={() => open ? clearPage() : void read(0)}>
        <SquareTerminal aria-hidden />{t("logs")}{loading && <Spinner />}</Button>
      <Button size="small" variant="ghost" data-action="follow-log" aria-haspopup="dialog"
        onClick={() => { clearPage(); follow(true); }}>
        <Radio aria-hidden />{t("stream.follow")}</Button>
      {error && <Alert status="warning">{t(error)}</Alert>}
      {page && <>
        {page.truncated && <p>{t("expired")}</p>}
        {page.chunks[0]?.nodeSequence ? page.chunks.map(chunk =>
          <div key={chunk.sequence} data-log-node={chunk.nodeId ?? chunk.step.kind} data-attempt={chunk.attempt}>
            <strong>{chunk.nodeId ?? chunk.step.kind} · {t("stream.attempt", { attempt: chunk.attempt! })}</strong>
            <pre tabIndex={0} aria-label={t("logs")}>{chunk.content}</pre>
          </div>) : <pre tabIndex={0} aria-label={t("logs")}>{page.chunks.map(chunk => chunk.content).join("") || t("noLog")}</pre>}
        {page.next !== null && <Button size="small" variant="secondary" disabled={loading}
          onClick={() => void read(page.next ?? 0)}>{t("next")}</Button>}
      </>}
    </div>
    {following && <Suspense fallback={<Spinner />}>
      <RunLogDialog flow={flow} reader={readLog.follow} close={() => follow(false)} onExpired={onExpired} />
    </Suspense>}
  </>;
}
