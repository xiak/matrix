import { sameDefinition, samePipelinePin, type PipelinePin, type WorkflowGraph } from "./workflowModel";

export type WorkflowTrace = {
  version: number;
  start: {
    id: string; workflowId: string; revision: number; digest: string; at: string;
    targets: Record<string, PipelinePin>;
    trigger: {
      scope: { tenantId: string }; projectId: string; sourceConnectionId: string; externalRepositoryId: string;
      repositoryBindingId: string; repositoryBindingDigest: string; sourceBranch: string; targetBranch: string;
      change: { number: number; action: "UPDATED"; headCommit: string; trustedBaseCommit: string };
    };
  };
  graph: WorkflowGraph;
  events: Receipt[];
};
// A directory entry can originate in Jira with no associated repository.
export type PlaybackTrace = Pick<WorkflowTrace, "graph" | "events" | "version"> & {
  start: Omit<WorkflowTrace["start"], "trigger"> & {
    trigger?: { repositoryBindingId: string; change: { trustedBaseCommit: string } };
  };
};
type Reason = "JIRA_MOVE_UNAVAILABLE" | "CHANGE_SUPERSEDED" | "WORKFLOW_CHANGED" | "REVISION_CHANGED" | "SALES_CLOSED";
type Outcome = "SUCCEEDED" | "FAILED" | "CANCELLED";
export type Receipt = {
  sequence: number; nodeId: string; recordedAt: string;
  kind: "PIPELINE_INVOKED" | "PIPELINE_COMPLETED" | "INVOCATION_BLOCKED" |
    "ISSUE_SYNCED" | "TRANSITION_CLAIMED" | "ISSUE_TRANSITIONED" | "TRANSITION_UNCONFIRMED";
  reason?: Reason; runId?: string; inputDigest?: string; outcome?: Outcome;
};
type Step = {
  state: "WAITING" | "READY" | "RUNNING" | "BLOCKED" | "SKIPPED" | Outcome;
  runId?: string; inputDigest?: string; reason?: Reason | "VERIFY_JIRA";
};

// Only the workflow's receipts advance the graph. The pipeline may already
// have finished while its result is still waiting to be acknowledged.
export function workflowFrame({ graph, events }: Pick<PlaybackTrace, "graph" | "events">, through = events.length) {
  if (!Number.isInteger(through) || through < 0 || through > events.length) return;
  const kinds = new Map(graph.nodes.map(n => [n.id, n.kind]));
  const steps = new Map<string, Step>();
  const ordered = graph.stages.flatMap(s => graph.nodes.filter(n => n.stageId === s.id));
  function advance() {
    for (const node of ordered) {
      const previous = steps.get(node.id);
      if (previous && previous.state !== "WAITING") continue;
      const parents = node.needs.map(id => steps.get(id)!.state);
      const skipped = parents.some(state => ["BLOCKED", "CANCELLED", "FAILED", "SKIPPED"].includes(state));
      const ready = parents.every(state => state === "SUCCEEDED");
      steps.set(node.id, { state: skipped ? "SKIPPED" : !ready ? "WAITING" : node.kind === "JOIN" ? "SUCCEEDED" : "READY" });
    }
  }
  advance();
  for (let index = 0; index < through; index++) {
    const e = events[index]!;
    const step = steps.get(e.nodeId);
    if (!step || e.sequence !== index + 1) return;
    const kind = kinds.get(e.nodeId);
    if (e.kind === "PIPELINE_INVOKED") {
      if (kind !== "PIPELINE") return;
      if (step.state !== "READY" || !e.runId || !e.inputDigest || e.reason !== undefined || e.outcome !== undefined) return;
      steps.set(e.nodeId, { state: "RUNNING", runId: e.runId, inputDigest: e.inputDigest });
    } else if (e.kind === "INVOCATION_BLOCKED") {
      if (step.state !== "READY" || !e.reason || e.outcome !== undefined || e.runId !== undefined || e.inputDigest !== undefined) return;
      if (kind !== "PIPELINE" && kind !== "JIRA_TRANSITION") return;
      if (e.reason === "JIRA_MOVE_UNAVAILABLE" ? kind !== "JIRA_TRANSITION" :
        !["CHANGE_SUPERSEDED", "WORKFLOW_CHANGED", "REVISION_CHANGED", "SALES_CLOSED"].includes(e.reason)) return;
      steps.set(e.nodeId, { state: "BLOCKED", reason: e.reason });
    } else if (e.kind === "PIPELINE_COMPLETED") {
      if (kind !== "PIPELINE" || step.state !== "RUNNING" || e.runId !== step.runId || e.inputDigest !== step.inputDigest || e.reason !== undefined ||
        !e.outcome || !["SUCCEEDED", "FAILED", "CANCELLED"].includes(e.outcome)) return;
      steps.set(e.nodeId, { ...step, state: e.outcome });
    } else {
      if (e.runId !== undefined || e.inputDigest !== undefined || e.reason !== undefined || e.outcome !== undefined) return;
      if (kind === "JIRA_SYNC" && e.kind === "ISSUE_SYNCED" && step.state === "READY") {
        steps.set(e.nodeId, { state: "SUCCEEDED" });
      } else if (kind === "JIRA_TRANSITION" && e.kind === "TRANSITION_CLAIMED" && step.state === "READY") {
        steps.set(e.nodeId, { state: "RUNNING" });
      } else if (kind === "JIRA_TRANSITION" && step.state === "RUNNING" &&
          events[index - 1]?.nodeId === e.nodeId && events[index - 1]?.kind === "TRANSITION_CLAIMED") {
        if (e.kind === "ISSUE_TRANSITIONED") steps.set(e.nodeId, { state: "SUCCEEDED" });
        else if (e.kind === "TRANSITION_UNCONFIRMED") steps.set(e.nodeId, { state: "BLOCKED", reason: "VERIFY_JIRA" });
        else return;
      } else return;
    }
    advance();
  }
  const all = Array.from(steps.values());
  const state = all.some(s => ["READY", "RUNNING", "WAITING"].includes(s.state)) ? "RUNNING" :
    all.every(s => s.state === "SUCCEEDED") ? "SUCCEEDED" : "FAILED";
  return { state, steps } as const;
}

// A task may have advanced since the caller read the instance. Its frozen
// graph, targets and every already observed receipt must still match.
export function extendsTrace(before?: PlaybackTrace, after?: WorkflowTrace) {
  if (!before) return true;
  if (!after || before.start.id !== after.start.id || before.start.workflowId !== after.start.workflowId ||
      before.version !== after.version ||
      before.start.at !== after.start.at || before.start.revision !== after.start.revision ||
      before.start.digest !== after.start.digest || !sameDefinition(before.graph, after.graph) ||
      !Object.entries(before.start.targets).every(([id, pin]) => samePipelinePin(pin, after.start.targets[id]))) return false;
  return before.events.every((e, i) => {
    const next = after.events[i];
    return next && e.kind === next.kind && e.recordedAt === next.recordedAt && e.nodeId === next.nodeId &&
      e.outcome === next.outcome && e.runId === next.runId && e.inputDigest === next.inputDigest && e.reason === next.reason;
  });
}
