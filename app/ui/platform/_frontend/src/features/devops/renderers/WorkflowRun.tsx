"use client";

import { lazy, Suspense, useCallback, useId, useMemo, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { CalendarCheck2, ChevronLeft, ChevronRight, CircleCheck, CircleDashed, CircleMinus, CircleStop, CircleX, GitBranch, LoaderCircle, Network, PackageCheck } from "lucide-react";
import { Button, NativeSelect, RefreshButton, Spinner, Table } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { Edge } from "../domain/releaseGraph";
import type { Candidate, ReleaseFlow } from "../repositories/releaseFlow";
import { requirementsClient, type IntegrationReview, type ReleaseIntegration } from "../repositories/requirements";
import type { ResourceChoice } from "../repositories/provisioning";
import { deliveryClient, stages, type ChangeEvidence, type ChangeReference, type DeliveryRoutes } from "../repositories/delivery";
import { changeTiming } from "../repositories/changeTiming";
import { CheckIssueNotice, moveSelection, RunDetails, RunLog, runMarkers } from "./DeliveryWorkbench";
import { stepProgress } from "./ReleaseCanvas";
import { InventoryEvidence } from "./ReleaseInventory";
import { PlanEvidence } from "./ReleasePlan";
import { useProjectRead } from "./useProjectRead";
import styles from "./PipelineRun.module.css";

const Summary = lazy(() => import("./ChangeTiming").then(m => ({ default: m.TimingSummary })));

type Access = { routes: DeliveryRoutes; credential: string; tenant: string; onExpired(): void };
type Stage = typeof stages[number];
type Progress = ChangeEvidence["flow"]["stages"][number]["state"] | "REJECTED" | "AWAITING_REVIEW" | "UNKNOWN";
type Point = { key: string; label: string; state: Progress; status: string; pipeline?: string; stage?: Stage; branch?: string };
type Column = { title: string; short: string; nodes: Point[] };
type Row = { id: string; name: string; source: string; marker?: string; check?: { id: string; kind: "PLAN_CHECK" | "INVENTORY_CHECK" } };
const marks = { SUCCEEDED: CircleCheck, WAITING: CircleDashed, RUNNING: LoaderCircle, SKIPPED: CircleMinus,
  FAILED: CircleX, REJECTED: CircleX, CANCELLED: CircleMinus, BLOCKED: CircleStop, AWAITING_REVIEW: CircleDashed,
  UNKNOWN: CircleDashed };
function tone(state: Progress) {
  if (state === "SUCCEEDED") return "passed";
  if (state === "RUNNING") return "active";
  if (state === "REJECTED" || state === "FAILED") return "failed";
  return state === "BLOCKED" || state === "SKIPPED" || state === "CANCELLED" ? "blocked" : "waiting";
}

export function workflowRunMarkers(items: Pick<ChangeReference, "pipelineId" | "runId">[], pipelines?: ResourceChoice[]) {
  const labels = new Map(pipelines?.map(p => [p.id, p.name]));
  return runMarkers(items, item => labels.get(item.pipelineId) ?? item.pipelineId);
}

function Board({ rows, columns, edges, selected, choose, children }: {
  rows: Row[]; columns: Column[]; edges: Edge[]; selected?: string; choose(key: string): void; children: ReactNode;
}) {
  const t = useTranslations("PipelineRuns");
  const pane = useId();
  const points = columns.flatMap(({ nodes }, i) => nodes.map((node, j) => ({
    ...node, x: 100 * (i + .5) / columns.length, y: 100 * (j + .5) / nodes.length
  })));
  const byId = new Map(points.map(p => [p.key, p]));
  const current = selected && byId.get(selected);
  const heading = rows.some(row => row.check) ? "inputs" : rows.some(row => row.marker) ? "runs" : "repositories";
  return <div className={styles.root} data-workflow>
    <section className={styles.scroller} aria-label={t("title")} onKeyDown={e => moveSelection(e, "focus")}>
      <div className={styles.flowLanes} data-columns={columns.length}>
        <div className={styles.repoHeading}>{t(heading)} <small>{rows.length}</small></div>
        <div className={styles.flowHeaders}>
          {columns.map(({ title, short, nodes }, index) => {
            const tones = nodes.map(n => tone(n.state));
            const status = tones.includes("failed") ? "failed" : tones.includes("active") ? "active" :
              tones.every(s => s === "passed") ? "passed" : "waiting";
            return <div key={title} className={styles.stage} data-stage={index} title={title} data-status-key={status}>
              <span>{title}</span><b>{short}</b>
            </div>;
          })}
        </div>
        <div className={styles.sources}>
          {rows.map(row => <div key={row.id} className={styles.repo}
            data-current={!!current && (row.check ? row.check.id === current.key : row.id === current.pipeline)}>
            {row.check?.kind === "INVENTORY_CHECK" ? <PackageCheck aria-hidden /> :
              row.check ? <CalendarCheck2 aria-hidden /> : <GitBranch aria-hidden />}
            <div><strong title={row.name}>{row.name}</strong>
              <small title={row.source}>{row.source}</small>
              {row.marker && <small data-workflow-run={row.id} title={row.id}>{row.marker}</small>}</div>
          </div>)}
        </div>
        <div className={styles.flowBody}>
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
            {edges.map(({ from, to }) => {
              const a = byId.get(from)!, b = byId.get(to)!;
              const mid = (a.x + b.x) / 2;
              return <path key={from + ":" + to} vectorEffect="non-scaling-stroke"
                data-muted={b.state !== "SUCCEEDED" && b.state !== "RUNNING"}
                data-current={selected === from || selected === to}
                d={`M${a.x} ${a.y} C${mid} ${a.y} ${mid} ${b.y} ${b.x} ${b.y}`} />;
            })}
          </svg>
          {columns.map(column => <div key={column.title} className={styles.flowColumn}>
          {column.nodes.map(({ key, label, status, state, branch, pipeline, stage }) => {
            const Icon = marks[state];
            const row = rows.find(r => r.id === pipeline);
            const title = [row?.name, row?.marker, branch, label, status].filter(Boolean).join(" · ");
            return <Button key={key} className={styles.flowNode} variant="ghost" aria-label={title} title={title}
              aria-controls={pane} aria-pressed={key === selected} data-node-id={key} data-pipeline={pipeline}
              data-workflow-stage={stage} data-step-state={state} onClick={() => choose(key)}>
              <Icon data-mark={tone(state)} aria-hidden />
              <span><strong>{branch && branch + " · "}{label}</strong><small>{status}</small></span>
              {(stage === "CHECK" || (!stage && pipeline)) && <Network className={styles.subflow} aria-hidden />}
            </Button>;
          })}</div>)}
        </div>
      </div>
    </section>
    <div id={pane} className={styles.detail} data-selected-step={selected}>{children}</div>
  </div>;
}

type CheckedItem = IntegrationReview["items"][number];
type WorkflowCheck = ChangeReference & {
  repositoryBindingId: string; changeNumber: number; headCommit: string; baseCommit: string; pipelineDigest: string;
  outcome?: "SUCCEEDED" | "CANCELLED" | "FAILED";
};
async function observedChange(client: ReturnType<typeof deliveryClient>, project: string, member: ChangeReference | CheckedItem | WorkflowCheck,
  signal: AbortSignal, scope: "delivery" | "admission") {
  const { pipelineId, runId, inputDigest } = member;
  const detail = await client.change(project, { pipelineId, runId, inputDigest }, signal);
  if ("repositoryBindingId" in member && (detail.repositoryBindingId !== member.repositoryBindingId ||
      detail.flow.changeNumber !== member.changeNumber || detail.flow.headCommit !== member.headCommit ||
      ("pipelineDigest" in member ? detail.flow.revisionDigest !== member.pipelineDigest ||
        member.outcome !== undefined && detail.flow.checkState !== member.outcome :
        scope === "admission" ? detail.flow.checkState !== member.checkState :
        member.mergeCommit && member.mergeCommit !== detail.delivery?.candidate.mergeCommit))) {
    throw new HttpProblem(409, "WORKFLOW_SOURCE_CHANGED");
  }
  return detail;
}

// Evidence for an existing MR is always read under the caller's own permissions.
export function PipelineEvidence({ project, source, observation, name, marker, verification, ...access }: Access & { project: string; name: string; marker?: string } & (
  { source: Candidate | ChangeEvidence; observation?: never; verification?: never } |
  { source?: never; observation: CheckedItem | WorkflowCheck; verification?(detail: ChangeEvidence): ReactNode }
)) {
  const { routes, credential, tenant, onExpired } = access;
  const t = useTranslations("ChangeTiming");
  const runs = useTranslations("PipelineRuns");
  const pipeline = useTranslations("PipelineConsole");
  const workflow = useTranslations("Requirements.integration.workflow");
  const [revision, refresh] = useState(0);
  const read = useCallback(async (signal: AbortSignal) => {
    const client = deliveryClient(tenant, credential, routes);
    const detail = observation ? await observedChange(client, project, observation, signal, "admission") :
      "flow" in source ? source : await client.releaseEvidence(project, source, signal);
    signal.throwIfAborted();
    const timing = await changeTiming(routes, credential, detail, signal);
    if (observation && timing.tasks.some(task => task.stage === "FETCH" && task.snapshot &&
        task.snapshot.trustedBaseCommit !== observation.baseCommit)) throw new HttpProblem(409, "WORKFLOW_SOURCE_CHANGED");
    return { detail, timing };
  }, [tenant, project, source, observation, routes, credential]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const data = result?.data;
  const moved = observation && result?.error === "changed";
  const evidence = <div data-workflow-pipeline={(observation ?? source).pipelineId} aria-busy={!result}>
    <div className={styles.bar}>
      <div className={styles.caption}><Network aria-hidden /><strong>{name}{marker && " · " + marker} · {runs("ci")}</strong>
        {data && <><span>MR #{data.detail.flow.changeNumber}</span>
          <code title={data.detail.flow.headCommit}>{data.detail.flow.headCommit.slice(0, 10)}</code></>}
      </div>
      {data && verification?.(data.detail)}
      {!moved && <RefreshButton data-action="refresh-workflow-pipeline" label={t("refresh")}
        refreshing={!result} onClick={() => refresh(r => r + 1)} />}
    </div>
    <div className={styles.flowPanel} data-change-timing={result?.error ?? (data ? "ready" : "loading")}>
      {data ? <Suspense fallback={<p role="status">{t("loading")}</p>}>
        {marker && <div className={styles.caption}>{pipeline("run")}<Table.Identifier value={data.detail.flow.runId} /></div>}
        {observation && "pipelineDigest" in observation && <>
          {data.detail.issue && <CheckIssueNotice issue={data.detail.issue} />}
          <RunLog key={observation.runId} flow={data.detail.flow}
            readLog={deliveryClient(tenant, credential, routes).log} onExpired={onExpired} />
        </>}
        {!data.timing.execution && <p>{runs("noTopology")}</p>}
        <Summary timing={data.timing} embedded routes={routes} credential={credential} onExpired={onExpired} />
      </Suspense> : result?.error ? <p role="alert">{moved ? workflow("changed") : t(result.error)}</p> : <p role="status">{t("loading")}</p>}
    </div>
  </div>;
  return observation ? <div className={styles.root}><div className={styles.detail}>{evidence}</div></div> : evidence;
}

export function ReleaseRun({ flow, pipelines, ...access }: Runtime) {
  const t = useTranslations("ReleaseFlow");
  const runs = useTranslations("PipelineRuns");
  const inventory = flow.inventoryCheck;
  const [selected, select] = useState(() => flow.planChecks?.find(c => c.status === "BLOCKED")?.nodeId ??
    (inventory?.status === "BLOCKED" ? inventory.nodeId : undefined));
  const { nodes, edges } = flow.graph!;
  const sources = nodes.filter(n => n.kind === "VERIFY");
  const rows: Row[] = sources.map(n => {
    const id = n.pipelineId!;
    return { id, name: pipelines.find(p => p.id === id)?.name ?? id,
      source: flow.candidates.find(m => m.pipelineId === id)!.repository };
  });
  for (const check of flow.planChecks ?? []) {
    rows.push({ id: "plan:" + check.nodeId, check: { id: check.nodeId, kind: "PLAN_CHECK" },
      name: check.name, source: t("PLAN_CHECK") + " · v" + check.version });
  }
  if (inventory) rows.push({ id: "inventory:" + inventory.nodeId, check: { id: inventory.nodeId, kind: "INVENTORY_CHECK" },
    name: t("INVENTORY_CHECK"), source: t(`inventory.${inventory.policy}`) });
  const checks = [...sources, ...nodes.filter(n => n.kind === "PLAN_CHECK"), ...nodes.filter(n => n.kind === "INVENTORY_CHECK")];
  const groups = [checks, nodes.filter(n => n.kind === "CONDITION"),
    nodes.filter(n => n.kind === "APPROVAL" || n.kind === "STOP"), nodes.filter(n => n.kind === "RELEASE")];
  const headings = ["verify", "condition", "approval", "release"] as const;
  const columns = groups.map((group, i): Column => ({
    title: i === 0 && (inventory || flow.planChecks) ? runs("checks") : runs(headings[i]!), short: runs(`short.${headings[i]!}`),
    nodes: group.map(n => {
      const state = stepProgress(n, flow.state, flow.steps);
      const branch = edges.find(e => e.to === n.id)?.on;
      return { key: n.id, label: n.condition ? t(n.condition) : t(n.kind === "RELEASE" ? "RELEASE_NODE" : n.kind),
        pipeline: n.pipelineId, branch: branch && t(branch), state: state ?? "UNKNOWN",
        status: state === "AWAITING_REVIEW" ? t("awaitReview") : state ? t(`step.${state}`) : runs("unknown") };
    })
  })).filter(c => c.nodes.length);
  const node = nodes.find(n => n.id === selected);
  const member = flow.candidates.find(c => c.pipelineId === node?.pipelineId);
  const result = flow.planChecks?.find(c => c.nodeId === selected);
  const picked = columns.flatMap(c => c.nodes).find(n => n.key === selected);
  return <Board rows={rows} columns={columns} edges={edges} selected={selected} choose={select}>
    {inventory && selected === inventory.nodeId ? <InventoryEvidence flow={flow} /> :
      result && flow.plan ? <PlanEvidence check={result} plan={flow.plan} /> :
      member ? <PipelineEvidence key={member.pipelineId} project={flow.projectId} source={member}
      name={rows.find(row => row.id === member.pipelineId)!.name} {...access} /> :
      <div className={styles.bar} role="status">{node && picked ? <div className={styles.caption}>
        <strong>{[picked.branch, picked.label, picked.status].filter(Boolean).join(" · ")}</strong>{t(`hint.${node.kind}`)}
      </div> : <p>{runs("choose")}</p>}</div>}
  </Board>;
}

type Runtime = Access & { flow: ReleaseFlow; pipelines: ResourceChoice[] };

export function DevelopmentScope({ flow, pipelines, ...access }: Runtime) {
  const t = useTranslations("PipelineRuns");
  const [current, setBatch] = useState(!!flow.digest);
  const props = { project: flow.projectId, pipelines, ...access };
  return <div className={styles.development}>
    {flow.digest && <div className={styles.scope}>
      <strong>{current ? t("batch") + " · v" + flow.version : t("byRequirement")}</strong>
      <Button size="small" variant="secondary" data-action="switch-workflow-scope" onClick={() => setBatch(!current)}>
        {current ? t("byRequirement") : t("batch")}
      </Button>
    </div>}
    {current && flow.digest ? <DevelopmentRun {...props} members={flow.candidates} /> :
      <RequirementScope {...props} />}
  </div>;
}

function RequirementScope(props: Access & Pick<Scope, "project" | "pipelines">) {
  const t = useTranslations("PipelineRuns");
  const r = useTranslations("Requirements");
  const pages = useTranslations("ProjectChanges");
  const { tenant, project, routes, credential, onExpired } = props;
  const client = useMemo(() => requirementsClient(tenant, project, credential, routes), [tenant, project, routes, credential]);
  const [cursors, turn] = useState<string[]>([]);
  const [id, choose] = useState("");
  const [version, setVersion] = useState(false);
  const after = cursors.at(-1);
  const read = useCallback((signal: AbortSignal) => client.list(after, undefined, signal), [client, after]);
  const result = useProjectRead(read, onExpired);
  const page = result?.data;
  const row = page?.items.find(item => item.id === id);
  const select = useMemo(() => row && (async (signal: AbortSignal) => {
    if (version) return client.releaseIntegration(row.release, signal);
    const current = await client.get(row.id, undefined, signal);
    if (current.version !== row.version || current.release !== row.release) throw new HttpProblem(409, "REQUIREMENT_CHANGED");
    return current;
  }), [client, row, version]);
  const selected = useProjectRead(select, onExpired);
  const source = selected?.data;
  const members = source && ("items" in source ? source.items : source.changes);
  function reset(next: string[]) {
    choose("");
    setVersion(false);
    turn(next);
  }
  if (!page) return result?.error ? <p role="alert">{r(result.error)}</p> : <Spinner />;
  if (!page.items.length && !after) return <p role="status">{r("empty")}</p>;
  return <>
    <div className={styles.scope}>
      <NativeSelect name="workflow-requirement" aria-label={r("requirement")} value={id}
        onChange={e => { setVersion(false); choose(e.currentTarget.value); }}>
        <option value="">{t("pick")}</option>
        {page.items.map(item => <option key={item.id} value={item.id}>{item.title} · v{item.version}</option>)}
      </NativeSelect>
      {(after || page.nextAfter) && <>
        <Button variant="ghost" size="small" iconOnly aria-label={pages("previous")} disabled={!after}
          onClick={() => reset(cursors.slice(0, -1))}><ChevronLeft aria-hidden /></Button>
        <Button variant="ghost" size="small" iconOnly aria-label={pages("next")} disabled={!page.nextAfter}
          onClick={() => reset([...cursors, page.nextAfter!])}><ChevronRight aria-hidden /></Button>
      </>}
      {row && <Button variant="secondary" size="small" data-action="workflow-version" aria-pressed={version}
        onClick={() => setVersion(!version)}>{version ? t("byRequirement") : t("byVersion")} · {row.release}</Button>}
    </div>
    {selected?.error ? <p role="alert">{r(selected.error)}</p> : row && !source ? <Spinner /> :
      source && ("items" in source ? <VersionSummary report={source} pipelines={props.pipelines} /> :
        <p>{source.id} · {r(source.state)} · {source.release}</p>)}
    {members && (members.length > 0 ? <DevelopmentRun {...props} members={members} /> :
      !version && <p>{r("noChanges")}</p>)}
  </>;
}

function VersionSummary({ report, pipelines }: { report: ReleaseIntegration; pipelines?: ResourceChoice[] }) {
  const t = useTranslations("Requirements.releaseIntegration");
  const r = useTranslations("Requirements");
  const { status, members, items, policy, conflicts } = report;
  if (status === "EMPTY") return <p role="status">{t("empty")}</p>;
  if (status === "LIMIT") return <p role="status">{t("limit", { count: policy.limits.maxRequirements })}</p>;
  const markers = workflowRunMarkers(items, pipelines);
  return <details className={styles.members}>
    <summary>{report.release} · {t("counts", { count: members.length, total: items.length })} · {t(status)}
      {!!conflicts.length && " · " + t("conflict")}</summary>
    {members.map(item => <p key={item.id}>{item.title} · v{item.version} · {r(item.state)} · {
      item.runIds.map(run => [items.find(row => row.runId === run)!.pipelineId, markers.get(run)].filter(Boolean).join(" · ")).join(", ") || r("noChanges")}</p>)}
  </details>;
}

type Source = Candidate | ChangeReference | ReleaseIntegration["items"][number];
type Scope = { project: string; members: Source[]; pipelines?: ResourceChoice[] };

export function WorkflowTrace(props: Access & Scope) {
  const t = useTranslations("PipelineRuns");
  const [open, toggle] = useState(false);
  const id = useId();
  return <div className={styles.trace}>
    <Button variant="secondary" size="small" data-action="show-workflow" aria-expanded={open}
      aria-controls={id} onClick={() => toggle(!open)}><Network aria-hidden />{t(open ? "hide" : "show")}</Button>
    <div id={id}>{open && <DevelopmentRun {...props} />}</div>
  </div>;
}

// A scope comes from one explicitly selected requirement revision, version
// report or frozen release. Never combine each repository's most recent run.
function DevelopmentRun({ project, members, pipelines, ...access }: Access & Scope) {
  const t = useTranslations("PipelineRuns");
  const timing = useTranslations("ChangeTiming");
  const p = useTranslations("PipelineConsole");
  const { tenant, routes, credential, onExpired } = access;
  const [selected, select] = useState<string>();
  const read = useCallback(async (signal: AbortSignal) => {
    const client = deliveryClient(tenant, credential, routes);
    const changes: ChangeEvidence[] = [];
    // A version can contain eight repositories. Keep requests bounded and
    // publish only a complete set: a failed permission check clears the view.
    for (let i = 0; i < members.length; i += 2) {
      signal.throwIfAborted();
      const pair = members.slice(i, i + 2);
      changes.push(...await Promise.all(pair.map(member => "inputDigest" in member ?
        observedChange(client, project, member, signal, "delivery") : client.releaseEvidence(project, member, signal))));
    }
    return changes;
  }, [project, members, tenant, routes, credential]);
  const result = useProjectRead(read, onExpired);
  const changes = result?.data;
  if (!changes) return result?.error ? <p role="alert">{timing(result.error)}</p> :
    <div className={styles.pending} role="status"><Spinner />{t("loading")}</div>;
  const markers = workflowRunMarkers(changes.map(({ pipelineId, flow }) => ({ pipelineId, runId: flow.runId })), pipelines);
  const rows = changes.map(({ pipelineId, flow, repositoryBindingId }, i) => {
    const member = members[i]!;
    const source = "repository" in member ? member.repository : repositoryBindingId;
    return { id: flow.runId, marker: markers.get(flow.runId), name: pipelines?.find(p => p.id === pipelineId)?.name ?? pipelineId,
      source: "MR #" + flow.changeNumber + " · " + source };
  });
  const columns: Column[] = stages.map((stage, i) => {
    const title = stage === "CHECK" ? t("ci") : stage === "PUBLISH" ? t("package") : p(`stage.${stage}`);
    return { title, short: t(`short.${stage}`), nodes: changes.map(({ flow }) => {
      const { state } = flow.stages[i]!;
      return { key: flow.runId + "-" + stage, label: title, state, status: p(`stageState.${state}`),
        pipeline: flow.runId, stage };
    }) };
  });
  const edges = columns.slice(1).flatMap((c, i) => c.nodes.map((node, row) => ({
    from: columns[i]!.nodes[row]!.key, to: node.key
  })));
  const node = columns.flatMap(c => c.nodes).find(n => n.key === selected);
  const detail = changes.find(change => change.flow.runId === node?.pipeline);
  const row = rows.find(r => r.id === node?.pipeline);
  return <Board rows={rows} columns={columns} edges={edges} selected={selected} choose={select}>
    {node && detail && row ? node.stage === "CHECK" ?
      <PipelineEvidence key={node.key} source={detail} name={row.name} marker={row.marker} project={project} {...access} /> :
      <div key={node.key} className={styles.flowPanel} data-workflow-receipt={node.stage}>
        <div className={styles.caption}><strong>{row.name}{row.marker && " · " + row.marker}</strong>{row.source}</div>
        <RunDetails review={{ evidence: detail, stage: node.stage, inlineStage: true }} pending={false}
          onExpired={onExpired} readLog={deliveryClient(tenant, credential, routes).log} />
      </div> : <div className={styles.bar} role="status">{t("selectStage")}</div>}
  </Board>;
}
