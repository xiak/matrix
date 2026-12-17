"use client";

import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, FormField, Input, TextArea, Typography } from "@ui/xiak";
import { useEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { applicationCenter, type Assessment, type Environment, type System } from "../repositories/applicationCenter";
import styles from "./ApplicationCenter.module.css";

export function ApplicationCenter({ account }: { account: string }) {
  const credential = useEffectiveCredential();
  return credential ? <Workspace key={account + credential} account={account} credential={credential} /> : null;
}

type Client = ReturnType<typeof applicationCenter>;

function Workspace({ account, credential }: { account: string; credential: string }) {
  const t = useTranslations("ApplicationCenter");
  const [project, setProject] = useState("");
  const [system, setSystem] = useState("");
  const [raw, setRaw] = useState("");
  const [assessment, setAssessment] = useState<Assessment>();
  const [view, setView] = useState<System>();
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function clear() {
    request.current?.abort();
    setPending(false);
    setView(undefined);
    setAssessment(undefined);
    setConfirm("");
    setError(false);
  }

  async function run(action: (client: Client) => Promise<void>) {
    if (pending) return;
    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    setError(false);
    setConfirm("");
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

  return <Card>
    <Card.Header>
      <div><Typography.Title as="h2" level={3}>{t("title")}</Typography.Title>
        <Typography.Text tone="muted">{t("hint")}</Typography.Text></div>
    </Card.Header>
    <Card.Body className={styles.content}>
      <form className={styles.row} onSubmit={(e) => { e.preventDefault(); refresh(); }}>
        <FormField label={t("project")}><Input required disabled={pending} value={project} onChange={(e) => { clear(); setProject(e.target.value); }} /></FormField>
        <FormField label={t("system")}><Input required disabled={pending} value={system} onChange={(e) => { clear(); setSystem(e.target.value); }} /></FormField>
        <Button type="submit" disabled={pending || !project || !system}>{t("load")}</Button>
      </form>
      <details>
        <summary>{t("import")}</summary>
        <div className={styles.content}>
          <FormField label={t("design")} hint={t("publicOnly")}>
            <TextArea value={raw} spellCheck={false} disabled={pending} onChange={(e) => { clear(); setRaw(e.target.value); }} />
          </FormField>
          <div><Button disabled={pending || !raw.trim()} variant="secondary" onClick={() => void run(async (client) => {
            const plan = await client.plan(raw);
            setAssessment(plan);
            setView(undefined);
            setProject(plan.design.project);
            setSystem(plan.design.system);
          })}>{t("evaluate")}</Button></div>
          {assessment && <div className={styles.content}>
            <strong>{assessment.design.project} / {assessment.design.system} / {assessment.design.environment} · r{assessment.design.revision}</strong>
            {(["purchase", "reuse", "customer"] as const).map((name) =>
              <div key={name}>{t(name)} · {assessment[name].join(", ") || "—"}</div>)}
            <ol>{assessment.batches.map((batch) => <li key={batch.join(",")}>{batch.join(" · ")}</li>)}</ol>
            <Alert status={assessment.recordable ? "info" : "warning"}>{assessment.blockers.join(" · ")}</Alert>
            <div><Button disabled={pending || !assessment.recordable} onClick={() => refresh((client) => client.save(assessment))}>{t("save")}</Button></div>
          </div>}
        </div>
      </details>
      {pending && <span role="status">{t("pending")}</span>}
      {error && <Alert status="warning">{t("error")}</Alert>}
      {view && <Typography.Text tone="muted">{t("asOf", { time: view.observedAt })}</Typography.Text>}
      {view?.environments.map(({ design, live, bindings, rollout }) => <section key={`${design.environment}/${design.revision}`} className={styles.environment}>
        <div className={styles.row}>
          <Typography.Title as="h3" level={3}>{design.environment}</Typography.Title>
          <Badge status="info">{design.region} · r{design.revision}</Badge>
        </div>
        {design.nodes.some(n => n.hosting) && <Releases design={design} rollout={rollout} pending={pending} run={run} refresh={refresh} />}
        {design.nodes.map((node) => {
          const deployment = live.deployments[node.key];
          const instance = live.instances[node.key];
          return <div className={styles.node} key={node.key}>
            <div><strong>{node.key}</strong> · {node.offering ?? node.contract ?? node.purpose} · {node.version}</div>
            <div>{node.source} · {node.owner}</div>
            {instance && <div>{instance.id} · v{instance.version} · {instance.ready ? t("ready") : t("unavailable")}</div>}
            {deployment && <div>{node.hosting?.application} / {node.hosting?.deployment} · {deployment.revision} · #{deployment.generation} · {deployment.phase} · {deployment.health}</div>}
          </div>;
        })}
        {design.links.map((link) => {
          const key = [design.environment, link.from, link.kind, link.to, link.input].join("/");
          const binding = bindings.find((b) => b.target.unit === link.to && b.target.input === link.input && b.state !== "RELEASED");
          const resource = design.nodes.find((n) => n.key === link.from);
          const unit = design.nodes.find((n) => n.key === link.to);
          return <div className={styles.node} key={key}>
            <div>{link.from} → {link.to} · {link.input ?? link.kind}</div>
            {binding ? <div className={styles.row}>
              <Badge status={binding.state === "ACTIVE" ? "success" : "info"}>{binding.state}</Badge>
              {binding.state !== "RELEASING" && (confirm === binding.id ? <>
                <span>{t("confirm", { service: link.to, resource: binding.resource })}</span>
                <Button size="small" variant="danger" disabled={pending} onClick={() => refresh((client) => client.release(design, binding))}>{t("release")}</Button>
                <Button size="small" variant="ghost" onClick={() => setConfirm("")}>{t("cancel")}</Button>
              </> : <Button size="small" variant="secondary" disabled={pending} onClick={() => setConfirm(binding.id)}>{t("review")}</Button>)}
            </div> : link.kind === "BINDS" && link.input && unit?.workloadKey && resource && resource.source !== "CUSTOMER" &&
              <form className={styles.row} onSubmit={(event) => {
                event.preventDefault();
                const form = new FormData(event.currentTarget);
                refresh((client) => client.bind(design, link.to, link.input!, String(form.get("resource")), Number(form.get("version"))));
              }}>
                <FormField label={t("resource")}><Input name="resource" required readOnly={!!resource.resource} defaultValue={resource.resource} /></FormField>
                <FormField label={t("version")}><Input name="version" type="number" min={1} required readOnly={!!resource.expectedVersion} defaultValue={resource.expectedVersion} /></FormField>
                <Button size="small" type="submit" disabled={pending}>{t("bind")}</Button>
              </form>}
          </div>;
        })}
      </section>)}
    </Card.Body>
  </Card>;
}

function Releases({ design, rollout, pending, run, refresh }: {
  design: Environment["design"]; rollout?: Environment["rollout"]; pending: boolean;
  run: (action: (client: Client) => Promise<void>) => Promise<void>;
  refresh: (action: (client: Client) => Promise<unknown>) => void;
}) {
  const t = useTranslations("ApplicationCenter");
  const [review, setReview] = useState<Awaited<ReturnType<Client["preview"]>>>();
  const [restore, setRestore] = useState(false);
  const plan = review?.preview ?? rollout;
  const active = rollout && !["SUCCEEDED", "RESTORED", "CANCELLED"].includes(rollout.state);
  return <div className={styles.rollout}>
    <strong>{t("rollout")}</strong>
    {!active && <details>
      <summary>{t("chooseChanges")}</summary>
      <form className={styles.content} onChange={() => setReview(undefined)} onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const changes = design.nodes.filter(n => n.hosting).map(({ key }) => ({
          unit: key, revision: String(form.get(key + "/revision") ?? "").trim(),
          version: String(form.get(key + "/version") ?? "").trim(), artifact: String(form.get(key + "/artifact") ?? "").trim()
        })).filter(x => x.revision || x.version || x.artifact);
        void run(async client => { setReview(await client.preview(design, changes)); });
      }}>
        {design.nodes.filter(n => n.hosting).map(n => <div key={n.key} className={styles.row}>
          <strong>{n.key} · {n.version}</strong>
          <FormField label={t("revision")}><Input disabled={pending} name={n.key + "/revision"} /></FormField>
          <FormField label={t("contract")}><Input disabled={pending} name={n.key + "/version"} /></FormField>
          <FormField label={t("artifact")}><Input disabled={pending} name={n.key + "/artifact"} /></FormField>
        </div>)}
        <Button disabled={pending} type="submit" variant="secondary">{t("preview")}</Button>
      </form>
    </details>}
    {plan && <>
      <div>{plan.id} · {plan.state}</div>
      <div>{t("regression")} · {plan.regression.join(", ")}</div>
      {plan.steps.map(s => <div key={s.unit} className={styles.node}>
        <strong>{t("batch", { count: s.batch })} · {s.unit} · {s.deployment} #{s.generation}</strong>
        <span>{s.previousRevision} ({s.previousVersion}) → {s.revision} ({s.version})</span>
        <span>{s.previousArtifact} → {s.artifact}</span>
        <span>{s.apply.operation ?? t("untouched")} {s.apply.result}</span>
        {s.restore.operation && <span>{t("recovery")} · {s.restore.operation} {s.restore.result}</span>}
      </div>)}
      <div className={styles.row}>
        {review && <Button disabled={pending} onClick={() => refresh(c => c.deploy(design, plan, review.proposal.changes))}>{t("approve")}</Button>}
        {active && ["RUNNING", "RECOVERING"].includes(plan.state) &&
          <Button disabled={pending} onClick={() => refresh(c => c.deploy(design, plan))}>{t("resume")}</Button>}
        {active && (plan.state === "FAILED" || (plan.state === "RUNNING" && !plan.steps.some(s => s.apply.resourceVersion && !s.apply.result))) &&
          (restore ? <><Button variant="danger" disabled={pending} onClick={() => refresh(c => c.deploy(design, plan, undefined, true))}>{t("confirmRestore")}</Button>
            <Button disabled={pending} variant="ghost" onClick={() => setRestore(false)}>{t("cancel")}</Button></> :
            <Button disabled={pending} variant="secondary" onClick={() => setRestore(true)}>{t("recovery")}</Button>)}
      </div>
    </>}
  </div>;
}
