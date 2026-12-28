"use client";

import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { ActionMenu, Alert, HelpDisclosure, Badge, Button, Card, FormField, Select, Table, Typography, Wizard } from "@ui/xiak";
import { useTranslations } from "next-intl";
import type { ExperienceApplicationDeploymentSnapshot } from "../domain/experience";
import type { UnifiedResourceScene } from "../scenes/consoleScene";
import { useConsoleFormat } from "./useConsoleFormat";
import styles from "./ApplicationDeploymentManagement.module.css";

type DeploymentAction = "update" | "stop" | "rollback";
type WorkflowStep = "edit" | "review";
type PreviewOutcome = "success" | "noChange" | "idempotencyConflict" | "versionConflict" | "operationInProgress" | "denied" | "unavailable" | "responseLost";
type FailedAttempt = Exclude<PreviewOutcome, "success">;
const previewOutcomes: PreviewOutcome[] = ["success", "noChange", "idempotencyConflict", "versionConflict", "operationInProgress", "denied", "unavailable", "responseLost"];

type MockOperation = {
  id: string;
  action: "UPDATE" | "STOP" | "ROLLBACK";
  state: "ACCEPTED" | "SUCCEEDED";
  responseStatus: 200 | 202;
  target: string;
  requestedBy: { type: "USER"; id: "principal-lin"; accessKeyId: "MOCK-pipeline-key" };
  requestId: string;
  createdAt: string;
};

function phaseStatus(phase: ExperienceApplicationDeploymentSnapshot["deployment"]["phase"]) {
  if (phase === "READY") return "success" as const;
  if (phase === "DEGRADED" || phase === "STOPPING") return "warning" as const;
  if (phase === "FAILED") return "danger" as const;
  return "info" as const;
}

function etag(resourceVersion: number) {
  return `"${resourceVersion}"`;
}

export function ApplicationDeploymentManagement({ resource, initialSnapshot }: {
  resource: UnifiedResourceScene;
  initialSnapshot: ExperienceApplicationDeploymentSnapshot | undefined;
}) {
  const t = useTranslations("ApplicationDeploymentManagement");
  const deploymentPhase = useTranslations("DeploymentPhase");
  const format = useConsoleFormat();
  const scenarioId = useId();
  const [snapshot, setSnapshot] = useState(initialSnapshot);
  const [action, setAction] = useState<DeploymentAction | null>(null);
  const [step, setStep] = useState<WorkflowStep | null>(null);
  const [revisionId, setRevisionId] = useState("");
  const [replicas, setReplicas] = useState("1");
  const [sourceGeneration, setSourceGeneration] = useState("");
  const [scenario, setScenario] = useState<PreviewOutcome>("success");
  const [attempt, setAttempt] = useState<FailedAttempt | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [lastOperation, setLastOperation] = useState<MockOperation | null>(null);
  const outcomeRef = useRef<HTMLHeadingElement>(null);
  const issueRef = useRef<HTMLDivElement>(null);
  const updateRef = useRef<HTMLButtonElement>(null);
  const moreRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<"update" | "more">("update");
  const [requestId, setRequestId] = useState("");
  const deployment = snapshot?.deployment;
  const rollbackSources = useMemo(() => snapshot?.acceptedGenerations.filter((item) => item.generation < (deployment?.generation ?? 0) && item.desiredState === "RUNNING") ?? [], [snapshot, deployment?.generation]);
  const blocked = Boolean(deployment?.currentOperationId) || ["PENDING", "PLACING", "APPLYING", "STOPPING"].includes(deployment?.phase ?? "");
  const steps = useMemo(() => ([{ id: "edit", label: t("steps.edit") }, { id: "review", label: t("steps.review") }]), [t]);

  useEffect(() => {
    if (lastOperation) outcomeRef.current?.focus();
  }, [lastOperation]);

  function clearWorkflow(restoreFocus = true) {
    setAction(null);
    setStep(null);
    setAttempt(null);
    setDraftError(null);
    setScenario("success");
    setRequestId("");
    if (restoreFocus) requestAnimationFrame(() => (opener.current === "update" ? updateRef.current : moreRef.current)?.focus());
  }

  function start(next: DeploymentAction, source: "update" | "more") {
    if (!snapshot || blocked) return;
    opener.current = source;
    setRequestId("");
    setAction(next);
    setAttempt(null);
    setDraftError(null);
    setScenario("success");
    setRevisionId(snapshot.revisions.find((item) => item.id !== snapshot.deployment.applicationRevisionId)?.id ?? snapshot.deployment.applicationRevisionId);
    setReplicas(String(snapshot.deployment.components[0]?.replicas ?? 1));
    setSourceGeneration(String(rollbackSources[0]?.generation ?? ""));
    if (next === "stop") {
      setRequestId(`mock-deployment-${crypto.randomUUID()}`);
      setStep("review");
    } else setStep("edit");
  }

  function review(event: FormEvent) {
    event.preventDefault();
    if (!snapshot || !action) return;
    if (action === "update" && revisionId === snapshot.deployment.applicationRevisionId && Number(replicas) === (snapshot.deployment.components[0]?.replicas ?? 0)) {
      setDraftError(t("outcomes.noChange"));
      return;
    }
    if (action === "rollback" && !rollbackSources.some((item) => String(item.generation) === sourceGeneration)) {
      setDraftError(t("rollbackUnavailable"));
      return;
    }
    setRequestId(`mock-deployment-${crypto.randomUUID()}`);
    setAttempt(null);
    setDraftError(null);
    setStep("review");
  }

  function apply(event: FormEvent) {
    event.preventDefault();
    if (!snapshot || !action) return;
    if (scenario !== "success") {
      setAttempt(scenario);
      if (scenario === "versionConflict") {
        setSnapshot({ ...snapshot, deployment: { ...snapshot.deployment, resourceVersion: snapshot.deployment.resourceVersion + 1 } });
        setRequestId("");
        setStep("edit");
      }
      if (["versionConflict", "unavailable", "responseLost"].includes(scenario)) setScenario("success");
      if (scenario !== "versionConflict") requestAnimationFrame(() => issueRef.current?.focus());
      return;
    }

    const source = rollbackSources.find((item) => String(item.generation) === sourceGeneration);
    const operationAction = action === "update" ? "UPDATE" : action === "stop" ? "STOP" : "ROLLBACK";
    const nextGeneration = snapshot.deployment.generation + 1;
    const now = new Date().toISOString();
    const recoveredTerminal = attempt === "responseLost";
    const operation: MockOperation = {
      id: `operation-preview-${snapshot.deployment.id}-${nextGeneration}`,
      action: operationAction,
      state: recoveredTerminal ? "SUCCEEDED" : "ACCEPTED",
      responseStatus: recoveredTerminal ? 200 : 202,
      target: snapshot.deployment.id,
      requestedBy: { type: "USER", id: "principal-lin", accessKeyId: "MOCK-pipeline-key" },
      requestId: requestId || `mock-deployment-${crypto.randomUUID()}`,
      createdAt: now
    };
    const currentComponent = snapshot.deployment.components[0];
    const nextRevision = action === "rollback" ? source?.applicationRevisionId ?? snapshot.deployment.applicationRevisionId : action === "update" ? revisionId : snapshot.deployment.applicationRevisionId;
    const nextReplicas = action === "rollback" ? source?.componentReplicas ?? currentComponent?.replicas ?? 1 : action === "update" ? Number(replicas) : currentComponent?.replicas ?? 1;
    setSnapshot({
      ...snapshot,
      deployment: {
        ...snapshot.deployment,
        resourceVersion: snapshot.deployment.resourceVersion + 1,
        generation: nextGeneration,
        desiredState: action === "stop" ? "STOPPED" : "RUNNING",
        phase: recoveredTerminal ? action === "stop" ? "STOPPED" : "READY" : action === "stop" ? "STOPPING" : "PENDING",
        observedGeneration: recoveredTerminal ? nextGeneration : snapshot.deployment.observedGeneration,
        applicationRevisionId: nextRevision,
        observedApplicationRevisionId: recoveredTerminal ? nextRevision : snapshot.deployment.observedApplicationRevisionId,
        currentOperationId: recoveredTerminal ? undefined : operation.id,
        components: snapshot.deployment.components.map((component, index) => index === 0 ? { ...component, replicas: nextReplicas, readyReplicas: recoveredTerminal && action !== "stop" ? nextReplicas : action === "stop" && recoveredTerminal ? 0 : component.readyReplicas } : component)
      }
    });
    setLastOperation(operation);
    clearWorkflow(false);
  }

  if (!snapshot || !deployment) return <Card variant="plain"><Card.Header><Typography.Title as="h3" level={3}>{t("title")}</Typography.Title></Card.Header><Card.Body><Alert status="info">{t("snapshotUnavailable")}</Alert></Card.Body></Card>;

  const selectedSource = rollbackSources.find((item) => String(item.generation) === sourceGeneration);
  const reviewTarget = action === "update"
    ? `${revisionId} · ${replicas} ${t("replicasUnit")}`
    : action === "stop" ? t("desiredStopped") : `${t("generation", { generation: sourceGeneration })} · ${selectedSource?.applicationRevisionId ?? "—"}`;
  const iamAction = action === "update" ? "paas.deployment.update" : action === "stop" ? "paas.deployment.stop" : "paas.deployment.rollback";
  const method = action === "rollback" ? `POST /v1/deployments/${deployment.id}/rollback` : `PUT /v1/deployments/${deployment.id}`;
  const retryable = attempt === "unavailable" || attempt === "responseLost";

  function editAgain() {
    setAttempt(null);
    setDraftError(null);
    setStep("edit");
  }

  return <Card variant="plain" aria-labelledby="application-deployment-title">
    <Card.Header description={!action ? t("hint") : undefined} actions={!action && <>
      <Button ref={updateRef} size="small" disabled={blocked} title={blocked ? t("operationPending") : undefined} onClick={() => start("update", "update")}>{t("update")}</Button>
      <ActionMenu triggerRef={moreRef} iconOnly label={t("moreActions")} actions={[
        { id: "rollback", label: t("rollback"), disabledReason: blocked ? t("operationPending") : rollbackSources.length ? undefined : t("rollbackUnavailable"), onSelect: () => start("rollback", "more") },
        { id: "stop", label: t("stop"), danger: true, disabledReason: blocked ? t("operationPending") : deployment.desiredState === "STOPPED" ? t("alreadyStopped") : undefined, onSelect: () => start("stop", "more") }
      ]} />
    </>}>
      <Typography.Title as="h3" id="application-deployment-title" level={3}>{t("title")}</Typography.Title>
      <Badge status="neutral">{t(action ? "mockOnly" : "mockCandidate")}</Badge>
    </Card.Header>
    <Card.Body stacked>
      {!action && lastOperation ? <Alert status={lastOperation.state === "SUCCEEDED" ? "success" : "info"}>{t(lastOperation.state === "SUCCEEDED" ? "recovered" : "accepted", { operation: lastOperation.id })}</Alert> : null}
      {!action && lastOperation ? <Card variant="plain" role="region" aria-labelledby="deployment-operation-title">
        <Card.Header><h4 ref={outcomeRef} tabIndex={-1} id="deployment-operation-title">{t("outcome.title")}</h4><Badge status={lastOperation.state === "SUCCEEDED" ? "success" : "info"}>{t(`outcome.states.${lastOperation.state}`)}</Badge></Card.Header>
        <Card.Body stacked>
          <Card.Facts layout="columns">
            <div><dt>{t("outcome.operationId")}</dt><dd><code>{lastOperation.id}</code></dd></div>
            <div><dt>{t("outcome.action")}</dt><dd><code>{lastOperation.action}</code></dd></div>
            <div><dt>{t("outcome.response")}</dt><dd><code>{lastOperation.responseStatus}</code></dd></div>
            <div><dt>{t("outcome.requestedBy")}</dt><dd>{t("outcome.userAttribution", { user: lastOperation.requestedBy.id, key: lastOperation.requestedBy.accessKeyId })}</dd></div>
            <div><dt>{t("outcome.requestId")}</dt><dd><code>{lastOperation.requestId}</code></dd></div>
            <div><dt>{t("outcome.createdAt")}</dt><dd>{format.timestamp(lastOperation.createdAt)}</dd></div>
            <div><dt>{t("resourceVersion")}</dt><dd><code>{etag(deployment.resourceVersion)}</code></dd></div>
          </Card.Facts>
          <Typography.Text tone="muted">{t(lastOperation.state === "SUCCEEDED" ? "outcome.recoveredBoundary" : "outcome.boundary")}</Typography.Text>
        </Card.Body>
      </Card> : null}

      {action === null ? <>
        <Card.Facts layout="summary" className={styles.runtime}>
          <div><dt>{t("phase")}</dt><dd><Badge status={phaseStatus(deployment.phase)}>{deploymentPhase(deployment.phase)}</Badge></dd></div>
          <div><dt>{t("desiredState")}</dt><dd>{t(`desired.${deployment.desiredState}`)}</dd></div>
          <div><dt>{t("generationLabel")}</dt><dd>{t("generationProgress", { current: deployment.generation, observed: deployment.observedGeneration })}</dd></div>
          <div><dt>{t("resourceVersion")}</dt><dd><code>{etag(deployment.resourceVersion)}</code></dd></div>
        </Card.Facts>
        <Card.Facts layout="columns">
          <div><dt>{t("revision")}</dt><dd><code>{deployment.applicationRevisionId}</code></dd></div>
          <div><dt>{t("observedRevision")}</dt><dd><code>{deployment.observedApplicationRevisionId}</code></dd></div>
          <div><dt>{t("placement")}</dt><dd><code>{deployment.placementPolicyId}</code></dd></div>
          <div><dt>{t("decision")}</dt><dd><code>{deployment.placementDecisionId ?? t("none")}</code></dd></div>
          <div><dt>{t("deployment")}</dt><dd><code>{deployment.id}</code></dd></div>
          <div><dt>{t("currentOperation")}</dt><dd>{deployment.currentOperationId ? <code>{deployment.currentOperationId}</code> : t("none")}</dd></div>
        </Card.Facts>
        <Table compact={["main", "detail", "value"]} aria-label={t("componentsTable")} mobileLayout="grid"><thead><Table.Row header><th scope="col">{t("component")}</th><th scope="col">{t("desiredReplicas")}</th><th scope="col">{t("readyReplicas")}</th></Table.Row></thead><tbody>{deployment.components.map((component) => <Table.Row key={component.name}><td><strong>{component.name}</strong></td><td data-label={t("desiredReplicas")}>{component.replicas}</td><td data-label={t("readyReplicas")}>{component.readyReplicas} / {component.replicas}</td></Table.Row>)}</tbody></Table>
        <HelpDisclosure label={t("deploymentHelp")}>{t("contractBoundary")}</HelpDisclosure>
      </> : <Wizard embedded label={t("workflowLabel")} steps={steps} currentStep={step === "edit" ? 0 : 1}
        title={step === "edit" ? t(`editTitles.${action}`) : t(`reviewTitles.${action}`)}
        description={step === "edit" ? t(`editHints.${action}`) : t("reviewHint")}
        onStepChange={action === "stop" ? undefined : editAgain}
        onSubmit={step === "edit" ? review : apply}
        actions={<>
          <Button type="button" variant="ghost" onClick={() => clearWorkflow()}>{t("cancel")}</Button>
          {step === "edit" ? <Button type="submit">{t("review")}</Button> : <>
            {action !== "stop" && <Button type="button" variant="secondary" onClick={editAgain}>{t("back")}</Button>}
            {(!attempt || retryable) && <Button type="submit">{attempt ? t(`retry.${attempt}`) : t("submit")}</Button>}
          </>}
        </>}>
        {step === "edit" ? <>
          {attempt === "versionConflict" ? <Alert status="warning">{t("outcomes.versionConflict", { etag: etag(deployment.resourceVersion) })}</Alert> : null}
          {draftError ? <Alert status="warning">{draftError}</Alert> : null}
          {action === "update" ? <FormField.Group>
            <FormField id="deployment-revision" label={t("revision")} hint={t("revisionHint")}><Select id="deployment-revision" value={revisionId} options={snapshot.revisions.map((item) => ({ value: item.id, label: item.label }))} onValueChange={(value) => { setRevisionId(value); setDraftError(null); }} /></FormField>
            <FormField id="deployment-replicas" label={t("desiredReplicas")} hint={t("replicasHint")}><Select id="deployment-replicas" value={replicas} options={[1, 2, 3, 4].map((value) => ({ value: String(value), label: String(value) }))} onValueChange={(value) => { setReplicas(value); setDraftError(null); }} /></FormField>
          </FormField.Group> : action === "rollback" ? <FormField id="deployment-rollback-generation" label={t("rollbackSource")} hint={t("rollbackHint")}><Select id="deployment-rollback-generation" value={sourceGeneration} options={rollbackSources.map((item) => ({ value: String(item.generation), label: `${t("generation", { generation: item.generation })} · ${item.applicationRevisionId} · ${format.timestamp(item.createdAt)}` }))} onValueChange={(value) => { setSourceGeneration(value); setDraftError(null); }} /></FormField> : <Alert status="warning">{t("stopWarning")}</Alert>}
        </> : <>
          <Card.Facts layout="summary">
            <div><dt>{t("current")}</dt><dd>{deployment.applicationRevisionId} · {deployment.components[0]?.replicas ?? 0} {t("replicasUnit")}</dd></div>
            <div><dt>{t("target")}</dt><dd><strong>{reviewTarget}</strong></dd></div>
          </Card.Facts>
          <Card.Facts>
            <div><dt>{t("resource")}</dt><dd>{resource.name}<small><code>{resource.id}</code></small></dd></div>
            <div><dt>{t("deployment")}</dt><dd><code>{deployment.id}</code></dd></div>
            <div><dt>{t("action")}</dt><dd><code>{iamAction}</code></dd></div>
            <div><dt>{t("request")}</dt><dd><code>{method}</code></dd></div>
            <div><dt>{t("concurrency")}</dt><dd><code>{`If-Match: ${etag(deployment.resourceVersion)}`}</code></dd></div>
            <div><dt>{t("requestId")}</dt><dd><code>{requestId}</code></dd></div>
          </Card.Facts>
          {attempt && <div tabIndex={-1} ref={issueRef}>
            <Alert status={attempt === "denied" || attempt === "idempotencyConflict" ? "danger" : "warning"}>{t(`outcomes.${attempt}`, { etag: etag(deployment.resourceVersion) })}</Alert>
          </div>}
          {action === "stop" && <Alert status="warning">{t("stopWarning")}</Alert>}
          {action === "rollback" && <Alert status="warning">{t("rollbackWarning")}</Alert>}
          <Typography.Text tone="muted">{t("submitBoundary")}</Typography.Text>
          <HelpDisclosure label={t("tryOtherOutcomes") + (scenario !== "success" ? ` · ${t(`scenarios.${scenario}`)}` : "")}>
            <FormField id={scenarioId} label={t("scenarioLabel")} hint={t("scenarioHint")}>
              <Select id={scenarioId} value={scenario} options={previewOutcomes.map((item) => ({ value: item, label: t(`scenarios.${item}`) }))} onValueChange={(value) => { setScenario(value as PreviewOutcome); setAttempt(null); }} />
            </FormField>
          </HelpDisclosure>
        </>}
      </Wizard>}
    </Card.Body>
  </Card>;
}
