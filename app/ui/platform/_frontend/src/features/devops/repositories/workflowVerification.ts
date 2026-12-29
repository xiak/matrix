import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validRequirementId } from "../domain/requirement";
import { changeTiming } from "./changeTiming";
import { pipelineID, states, validReference, type ChangeEvidence, type DeliveryRoutes, type TimingReference } from "./delivery";
import { isUTCInstant } from "./releaseImpact";
import type { IntegrationReview, Requirement } from "./requirements";

type Row = IntegrationReview["items"][number];
export type VerificationOrigin = {
  routes: DeliveryRoutes; credential: string; tenant: string; project: string;
  item: Requirement; row: Row; ordinal: number; original: ChangeEvidence;
};
type Entry = {
  scope: { tenantId: string }; projectId: string; requirementId: string; requirementVersion: number;
  itemOrdinal: number; entry: number; basisDigest: string;
};
type Receipt = Entry & { operationId: string };
type Child = TimingReference["flow"] & { inputDigest: string; headCommit: string };
export type Verification = Entry & Pick<Row, "pipelineId" | "runId" | "repositoryBindingId" | "inputDigest" |
  "changeNumber" | "headCommit" | "baseCommit"> & {
  definitionId: "requirement-verification"; definitionVersion: 1; instanceId: string; nodeId: string;
  revisionId: string; revisionDigest: string; eligible: boolean; reportTo: "WORKFLOW";
  operationId?: string; child?: Child;
};

export type VerificationLookup = {
  entry?: number; instanceId?: string; revisionId?: string; basisDigest?: string;
  operationId?: string; child?: Child; priorRunId?: string;
};

const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const digest = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const operation = (s?: string) => typeof s === "string" && /^operation-[a-f0-9]{64}$/.test(s);
function mismatch(): never { throw new HttpProblem(409, "WORKFLOW_VERIFICATION_CHANGED"); }
function instant(s: string) {
  if (!isUTCInstant(s) || s.length > 30) mismatch();
  return s.slice(0, 19) + s.slice(19, -1).replace(".", "").padEnd(9, "0");
}

export function canVerify(view: Verification) {
  return view.eligible && (!view.child || !!view.child.completedAt) && view.entry < Number.MAX_SAFE_INTEGER;
}

export function verificationClient({ routes, credential, tenant, project, item, row, ordinal, original }: VerificationOrigin) {
  const path = routes.devops + "projects/" + project + "/requirements/" + item.id + "/verifications";
  const headers = { Authorization: "Bearer " + credential };
  const ref = item.changes[ordinal - 1];
  const { flow } = original;
  function checkOrigin() {
    if (!tenant || !credential || !pipelineID.test(project) || !validRequirementId(item.id) || !positive(item.version) ||
        item.state !== "REVIEWED" || item.scope.tenantId !== tenant || item.projectId !== project ||
        !positive(ordinal) || !ref || !validReference(row) || ref.pipelineId !== row.pipelineId ||
        ref.runId !== row.runId || ref.inputDigest !== row.inputDigest || original.scope.tenantId !== tenant ||
        original.projectId !== project || original.pipelineId !== row.pipelineId || original.inputDigest !== row.inputDigest ||
        original.repositoryBindingId !== row.repositoryBindingId || flow.runId !== row.runId ||
        flow.changeNumber !== row.changeNumber || flow.headCommit !== row.headCommit || flow.checkState !== row.checkState) mismatch();
  }
  function checkEntry(value: Entry) {
    if (value?.scope?.tenantId !== tenant || value.projectId !== project || value.requirementId !== item.id ||
        value.requirementVersion !== item.version || value.itemOrdinal !== ordinal || !digest(value.basisDigest) ||
        !(value.entry === 0 || positive(value.entry))) mismatch();
  }
  function check(view: Verification) {
    checkEntry(view);
    if (view.definitionId !== "requirement-verification" || view.definitionVersion !== 1 || !digest(view.instanceId) ||
        view.nodeId !== "verify-" + ordinal || view.pipelineId !== row.pipelineId || view.runId !== row.runId ||
        view.inputDigest !== row.inputDigest || view.repositoryBindingId !== row.repositoryBindingId ||
        view.changeNumber !== row.changeNumber || view.headCommit !== row.headCommit || view.baseCommit !== row.baseCommit ||
        view.revisionDigest !== flow.revisionDigest || typeof view.revisionId !== "string" ||
        !/^pipeline-revision-[a-f0-9]{48}$/.test(view.revisionId) || view.reportTo !== "WORKFLOW" ||
        typeof view.eligible !== "boolean") mismatch();
    if (view.entry === 0) {
      if ("child" in view || "operationId" in view) mismatch();
      return;
    }
    const child = view.child;
    if (!child || !operation(view.operationId) || !validReference({ ...child, pipelineId: view.pipelineId }) ||
        item.changes.some(ref => ref.runId === child.runId) || child.inputDigest !== row.inputDigest || child.headCommit !== row.headCommit ||
        child.changeNumber !== row.changeNumber || child.revisionDigest !== view.revisionDigest ||
        !states.includes(child.checkState)) mismatch();
    const start = instant(child.startedAt);
    const closed = ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(child.checkState);
    if (closed ? !child.completedAt || instant(child.completedAt) < start : "completedAt" in child) mismatch();
  }

  return {
    async read(expected: VerificationLookup, signal: AbortSignal) {
      checkOrigin();
      const { entry } = expected;
      if (entry !== undefined && !positive(entry)) mismatch();
      const query = "?version=" + item.version + "&item=" + ordinal + (entry === undefined ? "" : "&entry=" + entry);
      const { status, body } = await requestJSONResponse<Verification>(path + query, { method: "GET", signal, headers });
      if (status !== 200) mismatch();
      check(body);
      if ((entry !== undefined && (body.entry !== entry || body.eligible)) ||
          (expected.instanceId && body.instanceId !== expected.instanceId) ||
          (expected.revisionId && body.revisionId !== expected.revisionId) ||
          (expected.basisDigest && body.basisDigest !== expected.basisDigest) ||
          (expected.operationId && body.operationId !== expected.operationId) ||
          (expected.priorRunId && body.child?.runId === expected.priorRunId) ||
          (expected.child && (body.child?.runId !== expected.child.runId ||
            instant(body.child.startedAt) !== instant(expected.child.startedAt)))) mismatch();
      return body;
    },
    async start(view: Verification, key: string, signal: AbortSignal): Promise<VerificationLookup> {
      checkOrigin();
      check(view);
      if (!key || !canVerify(view)) mismatch();
      const { status, body } = await requestJSONResponse<Receipt>(path, {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ requirementVersion: item.version, itemOrdinal: ordinal,
          expectedEntry: view.entry, basisDigest: view.basisDigest })
      });
      checkEntry(body);
      if (status !== 200 || body.entry !== view.entry + 1 || body.basisDigest !== view.basisDigest ||
          !operation(body.operationId) || body.operationId === view.operationId) mismatch();
      // A command acknowledges the operation only. Never substitute the latest entry for its exact readback.
      return { entry: body.entry, operationId: body.operationId, instanceId: view.instanceId,
        revisionId: view.revisionId, basisDigest: view.basisDigest, priorRunId: view.child?.runId };
    },
    async timing(view: Verification, signal: AbortSignal) {
      checkOrigin();
      check(view);
      const { child } = view;
      if (!child) mismatch();
      const data = await changeTiming(routes, credential, {
        scope: view.scope, projectId: project, pipelineId: row.pipelineId, inputDigest: child.inputDigest, flow: child
      }, signal);
      if (data.tasks.some(task => task.reportConfirmed !== undefined ||
        (task.snapshot && task.snapshot.trustedBaseCommit !== row.baseCommit))) mismatch();
      return data;
    }
  };
}
