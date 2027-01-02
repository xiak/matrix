import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { activationIssue, draftIssue, samePipelinePin, eventNode, validPipelinePin, type InvocationTarget, groups, nodeCodes, nodeKinds, sameDefinition, subjects, validName, type Definition, type Subject, type NodeKind } from "../domain/workflowModel";
import { workflowFrame, type PlaybackTrace } from "../domain/workflowExecution";
import type { GitLabWeb } from "./repositoryBindings";
import { pipelineID, validAssignment, validReference, validWorkflowTask, type WorkflowTask, type ChangeEvidence, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

export type Invocation = {
  playback?: { workflowName: string; nodeName: string; repositoryBindingId: string; repositoryBindingDigest: string; inputDigest: string };
  instanceId: string; workflowId: string; workflowVersion: number; nodeId: string; runId: string;
  state: "RUNNING" | "SUCCEEDED" | "FAILED" | "CANCELLED"; mergeRequest: number; headCommit: string; startedAt: string;
};
export type SharedInvocation = { target: InvocationTarget; call: Invocation };
type Scope = { scope: { tenantId: string }; projectId: string };
type Pin = { version: number; digest: string };
export type ModelSummary = Pin & {
  id: string; name: string; subject: Subject; action: "SAVE" | "ACTIVATE"; revision: number;
  actorId: string; recordedAt: string; active?: Pin;
};
export type WorkflowModel = Scope & ModelSummary & Definition;
export type ComparisonBasis = "previous" | "active";
type Comparison = Scope & { basis: ComparisonBasis; selected: ModelSummary; baseline: WorkflowModel };
export type ModelIntent = { action: "SAVE"; definition: Definition; current?: WorkflowModel } |
  { action: "ACTIVATE"; current: WorkflowModel };

function invalid(): never { throw new HttpProblem(409, "WORKFLOW_MODEL_MISMATCH"); }
const positive = (n: number) => Number.isSafeInteger(n) && n >= 1;
const pin = (p: Pin) => positive(p.version) && typeof p.digest === "string" && /^sha256:[0-9a-f]{64}$/.test(p.digest);
const same = (a?: Pin, b?: Pin) => a?.version === b?.version && a?.digest === b?.digest;

// An editor supports exactly the V1 capabilities it knows how to represent.
// A descriptor cannot introduce client code, a new field or broader bounds.
type ParameterName = "direction" | "targetStatus" | "base" | "mode" | "pipelineId" | "minimumReviews" | "reportType" | "timeoutHours";
export type Option = "PULL" | "PUSH" | "TARGET" | "SOURCE" | "OBSERVE" | "INVOKE" | "STATIC_ANALYSIS" | "DEPENDENCY_RISK";
const enumeration = (name: ParameterName, ...options: Option[]) => ({ name, type: "ENUM", required: true, options });
const parameters: Record<NodeKind, { name: ParameterName; type: string; required: boolean; options?: Option[];
  minimum?: number; maximum?: number; maxLength?: number }[]> = {
  JIRA_SYNC: [enumeration("direction", "PULL", "PUSH")],
  JIRA_TRANSITION: [{ name: "targetStatus", type: "TEXT", required: true, maxLength: 64 }],
  SHADOW_BRANCH: [enumeration("base", "TARGET", "SOURCE")],
  PIPELINE: [enumeration("mode", "OBSERVE", "INVOKE"), { name: "pipelineId", type: "PIPELINE", required: false }],
  CODE_REVIEW: [{ name: "minimumReviews", type: "INTEGER", required: true, minimum: 1, maximum: 8 }],
  SECURITY_CHECK: [enumeration("reportType", "STATIC_ANALYSIS", "DEPENDENCY_RISK")],
  APPROVAL: [{ name: "timeoutHours", type: "INTEGER", required: true, minimum: 1, maximum: 168 }],
  SOURCE_CHECK: [], EXECUTION_ORIGIN: [], JOINT_TEST: [], JOIN: []
};
type Descriptor = { kind: NodeKind; code: string; kindVersion: number; category: string; availability: string;
  parameters: typeof parameters[NodeKind] };

function checkCatalog(items: Descriptor[]) {
  if (!Array.isArray(items) || items.length !== nodeKinds.length) invalid();
  for (const group of groups) {
    for (const kind of group.kinds) {
      const item = items.find(it => it?.kind === kind);
      if (!item || item.code !== nodeCodes[kind] || item.kindVersion !== 1 || item.category !== group.name || item.availability !== (eventNode(kind) ? "CONDITIONAL" : "MODELING") ||
          !Array.isArray(item.parameters) || item.parameters.length !== parameters[kind].length) invalid();
      for (const expected of parameters[kind]) {
        const p = item.parameters.find(it => it?.name === expected.name);
        if (!p || Object.keys(p).length !== Object.keys(expected).length || expected.type !== p.type ||
            p.required !== expected.required || p.maxLength !== expected.maxLength || p.minimum !== expected.minimum ||
            p.maximum !== expected.maximum || (expected.options ? !Array.isArray(p.options) ||
              p.options.length !== expected.options.length || !expected.options.every(o => p.options!.includes(o))
              : p.options !== undefined)) invalid();
      }
    }
  }
  return items;
}

function summary(row: ModelSummary) {
  if (!row || typeof row.id !== "string" || !/^flow-[0-9a-f]{32}$/.test(row.id) ||
      !validName(row.name) || !subjects.includes(row.subject) || !positive(row.revision) || !pin(row) ||
      typeof row.actorId !== "string" || !pipelineID.test(row.actorId) || !isUTCInstant(row.recordedAt) ||
      row.revision < row.version || row.revision > 2 * row.version ||
      (row.active !== undefined ? !row.active || !pin(row.active) || Object.keys(row.active).length !== 2 ||
        row.revision - row.version > row.active.version || row.revision === row.version : row.revision !== row.version) ||
      (row.action === "ACTIVATE" ? !same(row, row.active) :
        row.action !== "SAVE" || (row.active && (row.active.version >= row.version || row.active.digest === row.digest)))) invalid();
}

function sameRecord(a: ModelSummary, b: ModelSummary) {
  return a.id === b.id && a.name === b.name && a.subject === b.subject && a.revision === b.revision &&
    same(a, b) && same(a.active, b.active) && a.action === b.action && a.recordedAt === b.recordedAt && a.actorId === b.actorId;
}

export type WorkflowExecution = Pin & {
  instanceId: string; workflowId: string; revision: number; name: string; startedAt: string;
  origin: "MERGE_REQUEST" | "JIRA"; state: "RUNNING" | "SUCCEEDED" | "FAILED"; eventCount: number;
  repositoryBindingId?: string; repositoryBindingDigest?: string; mergeRequest?: number; headCommit?: string; trustedBaseCommit?: string;
};
export type TaskFromWorkflow = { row: WorkflowExecution; trace: PlaybackTrace; task: WorkflowTask; node: string };
type History = Scope & { task?: WorkflowTask; items: WorkflowExecution[]; playback?: Pick<PlaybackTrace, "graph" | "events"> & {
  instanceId: string; targets: PlaybackTrace["start"]["targets"] }; gitLab?: GitLabWeb };

function executionTime(instant: string) {
  if (!isUTCInstant(instant) || instant.length > 30) invalid();
  return instant.slice(0, 19) + instant.slice(20, -1).padEnd(9, "0");
}

function execution(row: WorkflowExecution, activation?: WorkflowModel) {
  if (!row || !pin(row) || !positive(row.revision) || row.revision <= row.version || row.revision > 2 * row.version ||
      typeof row.instanceId !== "string" || !/^instance-[a-f0-9]{64}$/.test(row.instanceId) ||
      typeof row.workflowId !== "string" || !/^flow-[a-f0-9]{32}$/.test(row.workflowId) || !validName(row.name) ||
      !Number.isInteger(row.eventCount) || row.eventCount < 0 || row.eventCount > 67 ||
      !["RUNNING", "SUCCEEDED", "FAILED"].includes(row.state) || !["MERGE_REQUEST", "JIRA"].includes(row.origin)) invalid();
  if (activation && (activation.action !== "ACTIVATE" || row.workflowId !== activation.id || !same(row, activation) ||
      row.name !== activation.name || row.revision !== activation.revision ||
      activation.subject !== (row.origin === "JIRA" ? "REQUIREMENT" : "CHANGE") ||
      executionTime(row.startedAt) < executionTime(activation.recordedAt))) invalid();
  if (row.repositoryBindingId === undefined) {
    if (Object.keys(row).length !== 10 || row.origin !== "JIRA") invalid();
  } else if (Object.keys(row).length !== 15 || typeof row.repositoryBindingId !== "string" ||
      !pipelineID.test(row.repositoryBindingId) || typeof row.repositoryBindingDigest !== "string" ||
      !/^sha256:[0-9a-f]{64}$/.test(row.repositoryBindingDigest) || !row.mergeRequest || !positive(row.mergeRequest) ||
      typeof row.headCommit !== "string" || !/^[a-f0-9]{40}$/.test(row.headCommit) ||
      typeof row.trustedBaseCommit !== "string" || !/^[a-f0-9]{40}$/.test(row.trustedBaseCommit) ||
      row.headCommit === row.trustedBaseCommit) invalid();
  return executionTime(row.startedAt);
}

function playback(row: WorkflowExecution, data: History["playback"], activation?: WorkflowModel): PlaybackTrace {
  if (!data || data.instanceId !== row.instanceId || Object.keys(data).length !== 4 || draftIssue(data.graph) ||
      activationIssue(data.graph) || activation && !sameDefinition(data.graph, activation.graph) ||
      !Array.isArray(data.events) || data.events.length !== row.eventCount ||
      !data.targets || typeof data.targets !== "object" || Array.isArray(data.targets)) invalid();
  const { graph, events, targets } = data;
  const jira = row.origin === "JIRA";
  const referenced = new Set<string>();
  let pulls = 0, invocations = 0;
  for (const node of graph.nodes) {
    if (jira && !node.needs.length && node.kind !== "JIRA_SYNC") invalid();
    if (node.kind === "JIRA_SYNC") {
      if (!jira || node.direction !== "PULL" || node.needs.length) invalid();
      pulls++;
    } else if (node.kind === "JIRA_TRANSITION") {
      if (!jira || node.stageId !== graph.stages.at(-1)?.id) invalid();
    } else if (node.kind === "PIPELINE") {
      if (node.mode !== "INVOKE" || !node.pipelineId || !Object.hasOwn(targets, node.pipelineId) ||
          !validPipelinePin(targets[node.pipelineId]!) || node.pipelineRevision && !samePipelinePin(node.pipelineRevision, targets[node.pipelineId])) invalid();
      referenced.add(node.pipelineId);
      invocations++;
    } else if (node.kind !== "JOIN") invalid();
  }
  if (pulls !== Number(jira) || invocations > 32 || !!invocations !== !!row.repositoryBindingId ||
      referenced.size !== Object.keys(targets).length) invalid();
  const runs = new Set<string>();
  let previous = executionTime(row.startedAt);
  for (const e of events) {
    if (!e || typeof e.nodeId !== "string" || typeof e.kind !== "string" ||
        Object.keys(e).some(k => !["kind", "sequence", "nodeId", "recordedAt", "runId", "inputDigest", "outcome", "reason"].includes(k))) invalid();
    const stamp = executionTime(e.recordedAt);
    if (stamp < previous) invalid();
    previous = stamp;
    if (e.kind === "PIPELINE_INVOKED") {
      const node = graph.nodes.find(n => n.id === e.nodeId);
      if (node?.kind !== "PIPELINE" || !node.pipelineId || !e.runId || !e.inputDigest || runs.has(e.runId) ||
          !validReference({ pipelineId: node.pipelineId, runId: e.runId, inputDigest: e.inputDigest })) invalid();
      runs.add(e.runId);
    }
  }
  const trace = { graph, events, version: row.version, start: {
    id: row.instanceId, workflowId: row.workflowId, revision: row.revision, digest: row.digest, at: row.startedAt, targets,
    trigger: row.repositoryBindingId ? { repositoryBindingId: row.repositoryBindingId, change: { trustedBaseCommit: row.trustedBaseCommit! } } : undefined
  } };
  if (workflowFrame(trace)?.state !== row.state) invalid();
  return trace;
}

export function workflowModels(tenant: string, project: string, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project;
  async function request<T extends Scope>(signal: AbortSignal, path = "/workflow-models", payload?: object, key?: string) {
    if (!tenant || !credential || !pipelineID.test(project)) invalid();
    const { body, status } = await requestJSONResponse<T>(root + path, {
      signal, method: payload ? "POST" : "GET",
      headers: { Authorization: "Bearer " + credential, ...(key && {
        "Content-Type": "application/json", "Idempotency-Key": key
      }) },
      ...(payload && { body: JSON.stringify(payload) })
    });
    if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project) invalid();
    return body;
  }
  async function readInstance(signal: AbortSignal, id: string, activation?: WorkflowModel) {
    if (typeof id !== "string" || !/^instance-[a-f0-9]{64}$/.test(id)) invalid();
    const body = await request<History>(signal, "/workflow-instances?id=" + id);
    if (!Array.isArray(body.items) || body.items.length !== 1 || body.items[0]?.instanceId !== id) invalid();
    const row = body.items[0];
    execution(row, activation);
    const site = body.gitLab;
    if (site && (!row.repositoryBindingId || site.repositoryBindingId !== row.repositoryBindingId ||
        site.bindingDigest !== row.repositoryBindingDigest)) invalid();
    // An optional task link cannot invalidate an independently authorized replay.
    const link = body.task;
    const task = row.origin === "MERGE_REQUEST" && link && validWorkflowTask(link) && link.instanceId === id &&
      (link.requirement === undefined || validAssignment(link.requirement)) ? link : undefined;
    return { row, trace: playback(row, body.playback, activation), site, task };
  }
  function invokedNode(detail: Awaited<ReturnType<typeof readInstance>>, source: {
    nodeId: string; runId: string; inputDigest: string; pipelineId: string; revisionDigest: string; repositoryBindingId: string;
    repositoryBindingDigest: string; mergeRequest: number; headCommit: string; state: string;
  }) {
    const { row, trace } = detail;
    const node = trace.graph.nodes.find(n => n.id === source.nodeId);
    const invoked = trace.events.find(e => e.nodeId === source.nodeId && e.kind === "PIPELINE_INVOKED");
    const settled = trace.events.find(e => e.nodeId === source.nodeId && e.kind === "PIPELINE_COMPLETED");
    if (settled && ["SUCCEEDED", "FAILED", "CANCELLED"].includes(source.state) && settled.outcome !== source.state) invalid();
    if (row.mergeRequest !== source.mergeRequest || row.headCommit !== source.headCommit ||
        row.repositoryBindingId !== source.repositoryBindingId || row.repositoryBindingDigest !== source.repositoryBindingDigest ||
        node?.kind !== "PIPELINE" || node.pipelineId !== source.pipelineId ||
        trace.start.targets[source.pipelineId]?.contentDigest !== source.revisionDigest ||
        invoked?.runId !== source.runId || invoked.inputDigest !== source.inputDigest) invalid();
    return { node, settled };
  }
  function check(record: WorkflowModel) {
    summary(record);
    if (draftIssue(record.graph) || record.action === "ACTIVATE" && activationIssue(record.graph)) invalid();
  }
  return {
    async history(signal: AbortSignal, activation?: WorkflowModel) {
      if (activation) {
        check(activation);
        if (activation.action !== "ACTIVATE" || activation.projectId !== project || activation.scope.tenantId !== tenant) invalid();
      }
      const query = activation ? "?workflowId=" + activation.id + "&revision=" + activation.revision : "";
      const body = await request<History>(signal, "/workflow-instances" + query);
      if (Object.keys(body).length !== 3 || !Array.isArray(body.items) || body.items.length > 20) invalid();
      const ids = new Set<string>();
      let last = Infinity;
      for (const row of body.items) {
        execution(row, activation);
        const time = Date.parse(row.startedAt);
        if (ids.has(row.instanceId) || time > last) invalid();
        ids.add(row.instanceId);
        last = time;
      }
      return body.items;
    },
    async instance(signal: AbortSignal, selected: WorkflowExecution, activation?: WorkflowModel) {
      execution(selected, activation);
      const detail = await readInstance(signal, selected.instanceId, activation);
      if (Object.entries(selected).some(([key, value]) => detail.row[key as keyof WorkflowExecution] !== value) ||
          Object.keys(selected).length !== Object.keys(detail.row).length) invalid();
      return detail;
    },
    async callingInstance(signal: AbortSignal, check: ChangeEvidence) {
      const { workflow, flow, pipelineId } = check;
      if (!workflow || check.scope.tenantId !== tenant || check.projectId !== project || flow.replayOfRunId ||
          workflow.runId !== flow.runId || workflow.inputDigest !== check.inputDigest) invalid();
      const detail = await readInstance(signal, workflow.instanceId);
      invokedNode(detail, { ...workflow, pipelineId, revisionDigest: flow.revisionDigest, repositoryBindingId: check.repositoryBindingId,
        mergeRequest: flow.changeNumber, headCommit: flow.headCommit, state: flow.checkState });
      return { ...detail, focus: workflow.nodeId };
    },
    async sharedInstance(signal: AbortSignal, { target, call }: SharedInvocation) {
      const ref = call.playback;
      if (!ref || !validPipelinePin(target.pipelineRevision)) invalid();
      const detail = await readInstance(signal, call.instanceId);
      const { row } = detail;
      const { node, settled } = invokedNode(detail, { ...call, ...ref, pipelineId: target.pipelineId, revisionDigest: target.pipelineRevision.contentDigest });
      // Market status comes from the workflow receipt. A pending observation
      // can advance, but a terminal observation must still have its receipt.
      if (row.workflowId !== call.workflowId || row.version !== call.workflowVersion || row.startedAt !== call.startedAt ||
          row.name !== ref.workflowName || node.name !== ref.nodeName || call.state !== "RUNNING" && !settled ||
          !node.pipelineRevision || !samePipelinePin(node.pipelineRevision, target.pipelineRevision)) invalid();
      return { ...detail, focus: call.nodeId };
    },
    async catalog(signal: AbortSignal) {
      const { items, pipelines } = await request<Scope & { items: Descriptor[]; pipelines: InvocationTarget[] }>(signal, "/workflow-node-types");
      if (!Array.isArray(pipelines) || pipelines.length > 128) invalid();
      pipelines.forEach((row, index) => {
        if (!row || Object.keys(row).length !== 3 || typeof row.pipelineId !== "string" || !pipelineID.test(row.pipelineId) ||
            typeof row.name !== "string" || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(row.name) ||
            !validPipelinePin(row.pipelineRevision) || index && pipelines[index - 1]!.pipelineId >= row.pipelineId) invalid();
      });
      return { items: checkCatalog(items), pipelines };
    },
    async invocations(expected: InvocationTarget, signal: AbortSignal) {
      if (!pipelineID.test(expected.pipelineId)) invalid();
      const { target, items } = await request<Scope & { target: InvocationTarget; items: Invocation[] }>(
        signal, "/workflow-node-types/pipelines/" + expected.pipelineId);
      if (!validPipelinePin(expected.pipelineRevision) || target?.pipelineId !== expected.pipelineId || target.name !== expected.name || !validPipelinePin(target.pipelineRevision) ||
          !samePipelinePin(expected.pipelineRevision, target.pipelineRevision) || !Array.isArray(items) || items.length > 6) invalid();
      const runIds = new Set<string>(), nodes = new Set<string>();
      for (const row of items) {
        const ref = row?.playback;
        if (!row || Object.keys(row).length !== (ref ? 10 : 9) || !positive(row.workflowVersion) || !positive(row.mergeRequest) ||
            ![row.instanceId, row.workflowId, row.nodeId, row.runId, row.state, row.headCommit, row.startedAt].every(v => typeof v === "string") ||
            !/^instance-[0-9a-f]{64}$/.test(row.instanceId) || !/^flow-[0-9a-f]{32}$/.test(row.workflowId) ||
            !/^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/.test(row.nodeId) || !/^pipeline-run-[0-9a-f]{48}$/.test(row.runId) ||
            !["RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"].includes(row.state) || !isUTCInstant(row.startedAt) ||
            !/^[0-9a-f]{40}$/.test(row.headCommit) || runIds.has(row.runId) || nodes.has(row.instanceId + "/" + row.nodeId)) invalid();
        if (ref && (Object.keys(ref).length !== 5 || !validName(ref.workflowName) || !validName(ref.nodeName) ||
            typeof ref.repositoryBindingId !== "string" || !pipelineID.test(ref.repositoryBindingId) ||
            typeof ref.repositoryBindingDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(ref.repositoryBindingDigest) ||
            !validReference({ pipelineId: expected.pipelineId, runId: row.runId, inputDigest: ref.inputDigest }))) invalid();
        runIds.add(row.runId);
        nodes.add(row.instanceId + "/" + row.nodeId);
      }
      return items;
    },
    async list(signal: AbortSignal) {
      const { items } = await request<Scope & { items: ModelSummary[] }>(signal);
      if (!Array.isArray(items) || items.length > 16) invalid();
      const names = new Set<string>();
      items.forEach((row, i) => {
        summary(row);
        if ("graph" in row || names.has(row.name) || i && row.id <= items[i - 1]!.id) invalid();
        names.add(row.name);
      });
      return items;
    },
    async read(latest: ModelSummary, revision: number, signal: AbortSignal) {
      summary(latest);
      if (!positive(revision) || revision > latest.revision) invalid();
      const record = await request<WorkflowModel>(signal, "/workflow-models?id=" + latest.id + "&revision=" + revision);
      check(record);
      if (record.id !== latest.id || record.name !== latest.name || record.subject !== latest.subject ||
          record.revision !== revision || record.version > latest.version ||
          (record.version === latest.version && !same(latest, record)) ||
          (record.version === latest.active?.version && !same(latest.active, record)) ||
          (revision === latest.revision && !sameRecord(record, latest))) invalid();
      return record;
    },
    async compare(current: WorkflowModel, basis: ComparisonBasis, signal: AbortSignal) {
      check(current);
      if (current.scope.tenantId !== tenant || current.projectId !== project || current.version < 2 ||
          (basis === "active" ? current.action !== "SAVE" || !current.active : basis !== "previous")) invalid();
      const response = await request<Comparison>(signal, "/workflow-models?id=" + current.id +
        "&revision=" + current.revision + "&compare=" + basis);
      const { selected, baseline } = response;
      summary(selected);
      check(baseline);
      if (response.basis !== basis || !sameRecord(selected, current) || "graph" in selected ||
          baseline.scope?.tenantId !== tenant || baseline.projectId !== project || baseline.id !== current.id ||
          baseline.subject !== current.subject || baseline.name !== current.name || baseline.digest === current.digest) invalid();
      if (basis === "active") {
        if (baseline.action !== "ACTIVATE" || !same(baseline, current.active) ||
            baseline.revision - baseline.version !== current.revision - current.version) invalid();
      } else if (baseline.version !== current.version - 1 ||
        baseline.revision !== current.revision - (current.action === "ACTIVATE" ? 2 : 1) ||
        (current.action === "SAVE" && !same(baseline.active, current.active))) invalid();
      return baseline;
    },
    async write(intent: ModelIntent, key: string, signal: AbortSignal) {
      const { action, current } = intent;
      const expectedRevision = current?.revision ?? 0;
      const { name, subject, graph } = intent.action === "SAVE" ? intent.definition : intent.current;
      if (current) check(current);
      if (!key || !validName(name) || !subjects.includes(subject) || draftIssue(graph) ||
          current && (current.projectId !== project || current.scope.tenantId !== tenant || current.name !== name || current.subject !== subject) ||
          (action === "ACTIVATE" ? !current || same(current, current.active) || activationIssue(graph) :
            current && sameDefinition(current.graph, graph))) invalid();
      const payload = intent.action === "SAVE" ?
        { action, expectedRevision, ...(current && { id: current.id }), name, subject, graph } :
        { action, expectedRevision, id: intent.current.id, digest: intent.current.digest };
      const record = await request<WorkflowModel>(signal, "/workflow-models", payload, key);
      check(record);
      if (record.action !== action || record.name !== name || record.subject !== subject ||
          record.revision !== expectedRevision + 1 || current && record.id !== current.id ||
          !sameDefinition(graph, record.graph) || (action === "ACTIVATE" ? !same(record, current) :
            record.version !== (current?.version ?? 0) + 1 || !same(record.active, current?.active))) invalid();
      return record;
    }
  };
}
