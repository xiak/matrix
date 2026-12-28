"use client";

import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, Dialog, FormField, HelpDisclosure, Table, Input, Spinner, TextArea, Typography } from "@ui/xiak";
import { useEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { applicationCenter, type Assessment, type Environment, type RolloutImpact, type System } from "../repositories/applicationCenter";
import { useConsoleFormat } from "./useConsoleFormat";
import styles from "./ApplicationCenter.module.css";

export function ApplicationCenter({ account }: { account: string }) {
  const credential = useEffectiveCredential();
  return credential ? <Workspace key={account + credential} account={account} credential={credential} /> : null;
}

type Client = ReturnType<typeof applicationCenter>;

function Workspace({ account, credential }: { account: string; credential: string }) {
  const t = useTranslations("ApplicationCenter");
  const format = useConsoleFormat();
  const [project, setProject] = useState("");
  const [system, setSystem] = useState("");
  const [raw, setRaw] = useState("");
  const [assessment, setAssessment] = useState<Assessment>();
  const [view, setView] = useState<System>();
  const [confirm, setConfirm] = useState<Environment["bindings"][number]>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function clear() {
    request.current?.abort();
    setPending(false);
    setView(undefined);
    setAssessment(undefined);
    setConfirm(undefined);
    setError(false);
  }

  async function run(action: (client: Client) => Promise<void>) {
    if (pending) return;
    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    setError(false);
    setConfirm(undefined);
    try {
      await action(applicationCenter(credential, account, controller.signal));
    } catch {
      if (!controller.signal.aborted) { setError(true); setView(undefined); setAssessment(undefined); }
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }
  function refresh(action?: (client: Client) => Promise<unknown>) {
    void run(async (client) => {
      await action?.(client);
      setView(await client.load(project, system));
      setAssessment(undefined);
    });
  }

  return <Card variant="plain" className={styles.center}>
    <Card.Header description={t("hint")}>
      <Typography.Title as="h2" level={3}>{t("title")}</Typography.Title>
    </Card.Header>
    <Card.Body stacked>
      <form className={styles.lookup} onSubmit={(e) => { e.preventDefault(); refresh(); }}>
        <FormField.Group>
          <FormField label={t("project")}><Input required disabled={pending} value={project} onChange={(e) => { clear(); setProject(e.target.value); }} /></FormField>
          <FormField label={t("system")}><Input required disabled={pending} value={system} onChange={(e) => { clear(); setSystem(e.target.value); }} /></FormField>
        </FormField.Group>
        <Button type="submit" disabled={pending || !project || !system}>{t("load")}</Button>
      </form>
      <HelpDisclosure label={t("import")}>
        <div className={styles.content}>
          <FormField label={t("design")} hint={t("publicOnly")}>
            <TextArea rows={6} value={raw} spellCheck={false} disabled={pending} onChange={(e) => { clear(); setRaw(e.target.value); }} />
          </FormField>
          <div><Button disabled={pending || !raw.trim()} variant="secondary" onClick={() => void run(async (client) => {
            const plan = await client.plan(raw);
            setAssessment(plan);
            setView(undefined);
            setProject(plan.design.project);
            setSystem(plan.design.system);
          })}>{t("evaluate")}</Button></div>
          {assessment && <>
            <strong>{assessment.design.project} / {assessment.design.system} / {assessment.design.environment} · r{assessment.design.revision}</strong>
            <Card.Facts layout="summary">
              {(["purchase", "reuse", "customer"] as const).map((name) =>
                <div key={name}><dt>{t(name)}</dt><dd>{assessment[name].join(", ") || "—"}</dd></div>)}
            </Card.Facts>
            {assessment.batches.length > 0 && <ol className={styles.batches}>
              {assessment.batches.map((batch) => <li key={batch.join(",")}>{batch.join(" · ")}</li>)}
            </ol>}
            {assessment.blockers.length > 0 && <Alert status={assessment.recordable ? "info" : "warning"}>{assessment.blockers.join(" · ")}</Alert>}
            <div><Button disabled={pending || !assessment.recordable} onClick={() => refresh((client) => client.save(assessment))}>{t("save")}</Button></div>
          </>}
        </div>
      </HelpDisclosure>
      {pending && <span role="status">{t("pending")}</span>}
      {error && <Alert status="warning">{t("error")}</Alert>}
      {view && <Typography.Text tone="muted">{t("asOf", { time: format.timestamp(view.observedAt) })}</Typography.Text>}
      {view?.environments.map(({ design, live, bindings, rollout }) => <section key={`${design.environment}/${design.revision}`} className={styles.environment}>
        <div className={styles.row}>
          <Typography.Title as="h3" level={3}>{design.environment}</Typography.Title>
          <Badge status="info">{design.region} · r{design.revision}</Badge>
        </div>
        <Table compact={["main", "detail", "detail", "value"]} empty={!design.nodes.length && t("noNodes")} mobileLayout="grid" aria-label={t("nodes", { environment: design.environment })}>
          <thead><Table.Row header>
            <th scope="col">{t("node")}</th><th scope="col">{t("source")}</th>
            <th scope="col">{t("instance")}</th><th scope="col">{t("deployment")}</th>
          </Table.Row></thead>
          <tbody>{design.nodes.map((node) => {
            const deployment = live.deployments[node.key];
            const instance = live.instances[node.key];
            return <Table.Row key={node.key}>
              <td><strong>{node.key}</strong><small>{node.offering ?? node.contract ?? node.purpose} · {node.version}</small></td>
              <td data-label={t("source")}>{node.source}<small>{node.owner}</small></td>
              <td data-label={t("instance")}>{instance ? <>
                <Badge status={instance.ready ? "success" : "warning"}>{instance.ready ? t("ready") : t("unavailable")}</Badge>
                <small>{instance.id} · v{instance.version}</small>
              </> : "—"}</td>
              <td data-label={t("deployment")}>{deployment ? <>
                {deployment.phase} · {deployment.health}
                {node.hosting && <small>{node.hosting.application} / {node.hosting.deployment}</small>}
                <small>{deployment.revision} · #{deployment.generation}</small>
              </> : "—"}</td>
            </Table.Row>;
          })}</tbody>
        </Table>
        {design.links.map((link) => {
          const key = [design.environment, link.from, link.kind, link.to, link.input].join("/");
          const binding = bindings.find((b) => b.target.unit === link.to && b.target.input === link.input && b.state !== "RELEASED");
          const resource = design.nodes.find((n) => n.key === link.from);
          const unit = design.nodes.find((n) => n.key === link.to);
          return <div className={styles.binding} key={key}>
            <div>{link.from} → {link.to} · {link.input ?? link.kind}</div>
            {binding ? <div className={styles.row}>
              <Badge status={binding.state === "ACTIVE" ? "success" : "info"}>{binding.state}</Badge>
              {binding.state !== "RELEASING" && (confirm === binding ? <>
                <span>{t("confirm", { service: link.to, resource: binding.resource })}</span>
                <Button size="small" variant="danger" disabled={pending} onClick={() => refresh((client) => client.release(design, binding))}>{t("release")}</Button>
                <Button size="small" variant="ghost" onClick={() => setConfirm(undefined)}>{t("cancel")}</Button>
              </> : <Button size="small" variant="secondary" disabled={pending} onClick={() => setConfirm(binding)}>{t("review")}</Button>)}
            </div> : link.kind === "BINDS" && link.input && unit?.workloadKey && resource && resource.source !== "CUSTOMER" &&
              <form className={styles.lookup} onSubmit={(event) => {
                event.preventDefault();
                const form = new FormData(event.currentTarget);
                refresh((client) => client.bind(design, link.to, link.input!, String(form.get("resource")), Number(form.get("version"))));
              }}>
                <FormField.Group>
                  <FormField label={t("resource")}><Input name="resource" required readOnly={!!resource.resource} defaultValue={resource.resource} /></FormField>
                  <FormField label={t("version")}><Input name="version" type="number" min={1} required readOnly={!!resource.expectedVersion} defaultValue={resource.expectedVersion} /></FormField>
                </FormField.Group>
                <Button type="submit" disabled={pending}>{t("bind")}</Button>
              </form>}
          </div>;
        })}
        {design.nodes.some(n => n.hosting) && <Releases key={view.observedAt} environment={{ design, live, bindings, rollout }} pending={pending} run={run} refresh={refresh} />}
      </section>)}
    </Card.Body>
  </Card>;
}

function Releases({ environment, pending, run, refresh }: {
  environment: Environment; pending: boolean;
  run: (action: (client: Client) => Promise<void>) => Promise<void>;
  refresh: (action: (client: Client) => Promise<unknown>) => void;
}) {
  const t = useTranslations("ApplicationCenter");
  const { design, rollout } = environment;
  const [selection, setSelection] = useState<{ design: Environment["design"]; review: Awaited<ReturnType<Client["preview"]>> }>();
  // A fresh observation invalidates a prior confirmation, even at the same revision and timestamp.
  const review = selection?.design === design ? selection.review : undefined;
  const [restore, setRestore] = useState<Environment["rollout"]>();
  const [impact, setImpact] = useState<RolloutImpact | "loading" | "unavailable" | "changed">();
  const plan = review?.preview ?? rollout;
  const active = rollout && !["SUCCEEDED", "RESTORED", "CANCELLED"].includes(rollout.state);
  function discard() {
    setSelection(undefined);
    setImpact(undefined);
  }
  function inspect() {
    if (!review || pending) return;
    setImpact("loading");
    void run(async client => {
      try {
        setImpact(await client.impact(environment, review));
      } catch (error) {
        setSelection(undefined);
        if (error instanceof HttpProblem && (error.status === 401 || error.status === 403)) throw error;
        setImpact(error instanceof HttpProblem && error.status === 409 ? "changed" : "unavailable");
      }
    });
  }
  return <div className={styles.content}>
    <strong>{t("rollout")}</strong>
    {!active && <HelpDisclosure label={t("chooseChanges")}>
      <form className={styles.content} onChange={discard} onSubmit={event => {
        event.preventDefault();
        discard();
        const form = new FormData(event.currentTarget);
        const changes = design.nodes.filter(n => n.hosting).map(({ key }) => ({
          unit: key, revision: String(form.get(key + "/revision") ?? "").trim(),
          version: String(form.get(key + "/version") ?? "").trim(), artifact: String(form.get(key + "/artifact") ?? "").trim()
        })).filter(x => x.revision || x.version || x.artifact);
        void run(async client => { setSelection({ design, review: await client.preview(design, changes) }); });
      }}>
        {design.nodes.filter(n => n.hosting).map(n => <FormField.Group key={n.key} legend={`${n.key} · ${n.version}`}>
          <FormField label={t("revision")}><Input disabled={pending} name={n.key + "/revision"} /></FormField>
          <FormField label={t("contract")}><Input disabled={pending} name={n.key + "/version"} /></FormField>
          <FormField label={t("artifact")}><Input disabled={pending} name={n.key + "/artifact"} /></FormField>
        </FormField.Group>)}
        <div><Button disabled={pending} type="submit" variant="secondary">{t("preview")}</Button></div>
      </form>
    </HelpDisclosure>}
    {typeof impact === "string" && impact !== "loading" &&
      <p role="alert" data-rollout-impact={impact}>{t(`impact.${impact}`)}</p>}
    {review && typeof impact === "object" && <ImpactDialog snapshot={impact} close={() => setImpact(undefined)} />}
    {plan && <>
      <div className={styles.row}>
        <Badge status={plan.state === "FAILED" ? "warning" : "info"}>{plan.state}</Badge>
        {plan.id && <code>{plan.id}</code>}
        <span>{t("regression")} · {plan.regression.join(", ") || "—"}</span>
      </div>
      {plan.steps.map(s => <div key={s.unit} className={styles.step}>
        <strong>{t("batch", { count: s.batch })} · {s.unit}{s.deployment && ` · ${s.deployment}`}{s.generation != null && ` #${s.generation}`}</strong>
        <Card.Facts layout="columns">
          <div><dt>{t("before")}</dt><dd>
            {s.previousRevision || "—"}{s.previousVersion && ` (${s.previousVersion})`}
            {s.previousArtifact && <code>{s.previousArtifact}</code>}
          </dd></div>
          <div><dt>{t("after")}</dt><dd>
            {s.revision} ({s.version})
            {s.artifact && <code>{s.artifact}</code>}
          </dd></div>
        </Card.Facts>
        <Typography.Text tone="muted">{s.apply.operation ?? t("untouched")} {s.apply.result}</Typography.Text>
        {s.restore.operation && <span>{t("recovery")} · {s.restore.operation} {s.restore.result}</span>}
      </div>)}
      <div className={styles.row}>
        {review && <Button variant="secondary" data-action="rollout-impact" aria-haspopup="dialog"
          data-rollout-impact={impact === "loading" ? "loading" : undefined}
          aria-disabled={pending} aria-busy={impact === "loading"} onClick={inspect}>
          {impact === "loading" && <Spinner />}{t("impact.title")}</Button>}
        {review && <Button disabled={pending} onClick={() => refresh(c => c.deploy(design, plan, review.proposal.changes))}>{t("approve")}</Button>}
        {active && ["RUNNING", "RECOVERING"].includes(plan.state) &&
          <Button disabled={pending} onClick={() => refresh(c => c.deploy(design, plan))}>{t("resume")}</Button>}
        {active && (plan.state === "FAILED" || (plan.state === "RUNNING" && !plan.steps.some(s => s.apply.resourceVersion && !s.apply.result))) &&
          (restore === plan ? <><Button variant="danger" disabled={pending} onClick={() => refresh(c => c.deploy(design, plan, undefined, true))}>{t("confirmRestore")}</Button>
            <Button disabled={pending} variant="ghost" onClick={() => setRestore(undefined)}>{t("cancel")}</Button></> :
            <Button disabled={pending} variant="secondary" onClick={() => setRestore(plan)}>{t("recovery")}</Button>)}
      </div>
    </>}
  </div>;
}

function ImpactDialog({ snapshot, close }: { snapshot: RolloutImpact; close(): void }) {
  const t = useTranslations("ApplicationCenter.impact");
  const labels = useTranslations("ReleaseImpact");
  const deploymentPhase = useTranslations("DeploymentPhase");
  const stamp = (time: string) => <time dateTime={time}>{time.slice(0, 19).replace("T", " ")} UTC</time>;
  return <Dialog open title={t("title")} closeLabel={t("close")} onClose={close}>
    <div className={styles.impact} data-rollout-impact="ready">
      <header>
        <strong>{snapshot.project} / {snapshot.system} / {snapshot.environment}</strong>
        <p>{snapshot.region} · r{snapshot.revision} · {stamp(snapshot.observedAt)}</p>
      </header>
      {snapshot.unknown.length > 0 && <div className={styles.unknown} data-impact-group="unknown">
        <Badge status="warning">{t("unknown")}</Badge> {snapshot.unknown.join(", ")}
      </div>}
      {(["deploy", "regression", "observe"] as const).map(group =>
        <section key={group} data-impact-group={group}>
          <h3>{t(group)} · {snapshot[group].length}</h3>
          {snapshot[group].map(unit => {
            const target = snapshot.targets.find(row => row.unit === unit);
            const bindings = snapshot.bindings.filter(row => row.unit === unit);
            return <div key={unit} data-impact-unit={unit} className={styles.unit}>
              <div>
                <strong>{unit}</strong>
                {target && <span>{deploymentPhase(target.phase)}</span>}
                {target && <Badge status={target.health === "UNHEALTHY" ? "danger" : "neutral"}>{labels(target.health)}</Badge>}
              </div>
              {target && <p>{target.application} / {target.deployment} · {target.revision} · #{target.generation}</p>}
              {(target || bindings.length > 0) && <details>
                <summary>{t("evidence")}</summary>
                {target && <>
                  <p>{labels("resource")} {target.resourceVersion} · {stamp(target.observedAt)}</p>
                  <code>{target.digest}</code>
                </>}
                {bindings.map(row => <p key={row.input}>
                  {row.input} · {row.node} → {row.resource} v{row.version} · {t("binding")} v{row.bindingVersion}
                </p>)}
              </details>}
            </div>;
          })}
        </section>
      )}
      <details>
        <summary>{t("digests")}</summary>
        <p>{t("preview")}</p><code>{snapshot.previewDigest}</code>
        <p>{t("snapshot")}</p><code>{snapshot.digest}</code>
      </details>
      <p>{t("note")}</p>
    </div>
  </Dialog>;
}
