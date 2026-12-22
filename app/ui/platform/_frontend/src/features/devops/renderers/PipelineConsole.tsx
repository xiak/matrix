"use client";

import { useEffect, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { Boxes, CheckCheck, GitMerge, GitPullRequest, RefreshCw } from "lucide-react";
import { NativeSelect, Alert, Badge, Button, FormField, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { type DeliveryRoutes, deliveryClient, pipelineID, type Timeline } from "../repositories/delivery";
import { PipelineSetup } from "./PipelineSetup";
import { registrationClient } from "../repositories/registration";
import { setupClient, pause, type Directory, type Location } from "../repositories/provisioning";
import styles from "./PipelineConsole.module.css";

type Props = {
  view?: "overview" | "pipelines" | "environments"; routes: DeliveryRoutes; tenant: string; credential: string; directory: Directory; project: string; canCreate: boolean;
  hosting: boolean; canProvision: boolean; onCreated: (value: Timeline) => void;
};

export default function PipelineConsole(props: Props) {
  return <Workspace key={JSON.stringify([props.tenant, props.credential])} {...props} />;
}

type LogView = { id: string; content: string; next: number | null; truncated: boolean };
type Notice = "changed" | "denied" | "unavailable" | "invalid" | "missing";

function State({ value }: { value: Timeline["checks"][number]["state"] | Timeline["deliveries"][number]["phase"] }) {
  const t = useTranslations("PipelineConsole");
  const tone = ["SUCCEEDED", "PUBLISHED", "DEPLOYED"].includes(value) ? "success" :
    ["FAILED", "BUILD_FAILED", "PUBLISH_FAILED", "DEPLOY_FAILED", "ROLLBACK_FAILED", "MANUAL_INTERVENTION"].includes(value) ? "danger" :
    value === "ROLLED_BACK" ? "warning" :
    ["CANCELLED", "SUPERSEDED"].includes(value) ? "neutral" : "info";
  return <Badge status={tone}>{t(value)}</Badge>;
}

function Workspace({ view = "overview", routes, tenant, credential, directory, project, canCreate, hosting, canProvision, onCreated }: Props) {
  const t = useTranslations("PipelineConsole");
  const locale = useLocale();
  const expire = useExpireEffectiveCredential();
  const client = deliveryClient(tenant, credential, routes);
  const [creating, setCreating] = useState<"create" | "manage">();
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<Timeline>();
  const [log, setLog] = useState<LogView>();
  const [notice, setNotice] = useState<Notice>();
  const [confirming, setConfirming] = useState(false);
  const [pending, setPending] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  const date = (value: string) => new Date(value).toLocaleString(locale, { dateStyle: "medium", timeStyle: "medium" });
  function clear() {
    setConfirming(false);
    active.current?.abort();
    setPending(false);
    setLog(undefined);
    setResult(undefined);
    setNotice(undefined);
  }
  async function load(id?: string, cursor = 0, selected = query) {
    setConfirming(false);
    if (!pipelineID.test(selected) || !directory.pipelines.some((p) => p.id === selected && p.projectId === project)) { clear(); setNotice("invalid"); return; }
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 15000);
    setPending(true);
    setLog(undefined);
    setNotice(undefined);
    if (!id) setResult(undefined);
    try {
      if (id) {
        const page = await client.log(id, cursor, request.signal);
        if (!request.signal.aborted) setLog({ ...page, id });
      } else {
        const page = await client.timeline(selected, request.signal);
        if (!request.signal.aborted) setResult(page);
      }
    } catch (e) {
      if (request.signal.aborted) return;
      setResult(undefined);
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 404 ? "missing" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !request.signal.aborted) setPending(false);
    }
  }
  async function toggle() {
    setConfirming(false);
    if (!result?.executor || pending) return;
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 15000);
    setNotice(undefined);
    setPending(true);
    try {
      const executor = await setupClient(tenant, credential, request.signal, routes).toggle(result);
      if (!request.signal.aborted) setResult({ ...result, executor });
    } catch (error) {
      if (request.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 409 ? "changed" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !request.signal.aborted) setPending(false);
    }
  }
  async function restore() {
    if (!result || !confirming || pending) return;
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const { signal } = request;
    setNotice(undefined);
    setPending(true);
    setConfirming(false);
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 150000);
    try {
      const receipt = await registrationClient(tenant, credential, signal, routes).rollback(result);
      if (!signal.aborted) setResult({ ...result, rollbackRequest: receipt });
      for (let i = 0; i < 78; i++) {
        await pause(signal);
        const page = await client.timeline(result.pipelineId, signal);
        if (signal.aborted) return;
        setResult(page);
        if (page.deliveries[0]?.candidate.runId !== receipt.runId ||
            ["ROLLED_BACK","ROLLBACK_FAILED"].includes(page.deliveries[0].phase)) break;
      }
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 409 ? "changed" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !signal.aborted) setPending(false);
    }
  }
  const pipelines = directory.pipelines.filter((p) => p.projectId === project);
  const environments = view === "environments";
  const slot = result?.executor;
  const latest = result?.deliveries[0];
  const artifact = result?.artifacts[0];
  return <section className={styles.panel} aria-label={t("title")} aria-busy={pending}>
    <div className={styles.header}>
      <div><Typography.Title as="h2" level={3}>{t(environments ? "views.environments" : "title")}</Typography.Title>
        <Typography.Text tone="muted">{t(environments ? "environmentHint" : !pipelines.length ? "firstPipeline" : "scope")}</Typography.Text></div>
      {!creating && <div className={styles.actions}>
        <Button type="button" variant="ghost" disabled={!directory.connections.length} onClick={() => { clear(); setCreating("manage"); }}>{t("manage")}</Button>
        {!environments && <Button type="button" disabled={!canCreate || !directory.connections.length} onClick={() => { clear(); setCreating("create"); }}>{t("create")}</Button>}
      </div>}
      {!creating && view === "overview" && pipelines.length > 0 && <form className={styles.lookup} onSubmit={(e) => { e.preventDefault(); void load(); }}>
        <FormField label={t("pipeline")}><NativeSelect className={styles.select} name="pipeline" required value={query}
          onChange={(e) => { clear(); setQuery(e.currentTarget.value); }}>
          <option value="">{t("pickPipeline")}</option>
          {pipelines.map((item) =>
            <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </NativeSelect></FormField>
        <Button type="submit" disabled={pending || !query}><RefreshCw size={15} aria-hidden />{result ? t("refresh") : t("open")}</Button>
      </form>}
    </div>
    {!creating && environments && hosting && <DeploymentTargets routes={routes} tenant={tenant} credential={credential} />}
    {!creating && view === "pipelines" && pipelines.map((item) => <div className={styles.route} key={item.id}>
      <strong>{item.name}</strong><code>{item.id}</code>
      <Button type="button" variant="ghost" disabled={pending} onClick={() => {
        clear(); setQuery(item.id); void load(undefined, 0, item.id);
      }}>{t(result?.pipelineId === item.id ? "refresh" : "open")}</Button>
    </div>)}
    {creating && <PipelineSetup routes={routes} project={project} connections={directory.connections} hosting={hosting} canProvision={canProvision} manage={creating === "manage"} tenant={tenant} credential={credential} onClose={() => setCreating(undefined)}
      onReady={(value) => { onCreated(value); setQuery(value.pipelineId); setCreating(undefined); setResult(value); }} />}
    {pending && <p role="status">{t("loading")}</p>}
    {notice && <Alert status="warning">{t(notice)}</Alert>}
    {result && <>
      <div className={styles.context}><strong>{result.projectId} / {result.pipelineId}</strong>
        <code title={result.revisionDigest}>{result.revisionDigest.slice(0, 19)}</code>
        {(!slot || slot.ready) && <Badge status={result.enrollment ? "success" : "neutral"}>{result.enrollment ? t("enabled") : t("disabled")}</Badge>}
      </div>
      {slot && result.enrollment && <section className={styles.setup} aria-label={t("executor")}>
        <div className={styles.header}>
          <strong>{t("executor")} · {slot.id}</strong>
          <Badge status={slot.ready ? "success" : "warning"}>{slot.command.paused ? t("paused") : !slot.online ? t("offline") : slot.ready ? t("ready") : t("connecting")}</Badge>
          <Button disabled={pending || (slot.command.paused && !slot.online)} onClick={() => void toggle()}>
            {slot.command.paused ? t("resume") : t("pause")}</Button>
        </div>
        <div className={styles.line}><code>go build {slot.command.package || "."}</code><span>→ Zot · {result.enrollment.destination.repository}</span>
          {result.enrollment.target && <span>→ {result.enrollment.target.applicationId} / {result.enrollment.target.deploymentId} / {result.enrollment.target.component}</span>}
          <time dateTime={slot.lastSeen}>{t("heartbeat")} {date(slot.lastSeen)}</time></div>
        <Typography.Text tone="muted">{slot.command.paused ? t("pauseHint") : slot.ready ? t("nextMR") : t("refreshHint")}</Typography.Text>
      </section>}
      {slot && result.enrollment?.target && latest?.handoff && latest.artifact && latest.version > 0 &&
        ["DEPLOYED","DEPLOY_FAILED"].includes(latest.phase) && <section className={styles.restore} aria-label={t("rollback")}>
          <div className={styles.header}>
            <strong>{t("generation")} {latest.handoff.generation} · {result.enrollment.target.deploymentId} / {result.enrollment.target.component}</strong>
            {result.rollbackRequest ? <Badge status="info">{t("rollbackQueued")}</Badge> :
              !confirming && <Button type="button" disabled={pending || !slot.online} variant="ghost"
                onClick={() => setConfirming(true)}>{t("rollback")}</Button>}
          </div>
          {confirming && <div role="group" aria-label={t("confirmRollback")}>
            <p>{t("previous")} <code>{latest.handoff.previousRevisionId}</code> · {t("generation")} {latest.handoff.sourceGeneration}</p>
            <p>{t("restoreHint")}</p>
            <div className={styles.actions}><Button type="button" onClick={() => void restore()} disabled={pending}>{t("confirmRollback")}</Button>
              <Button type="button" variant="ghost" onClick={() => setConfirming(false)}>{t("noRollback")}</Button></div>
          </div>}
        </section>}
      <div className={styles.summary}>
        <div><span><GitPullRequest />{t("latestCheck")}</span>{result.checks[0] ?
          <strong>#{result.checks[0].changeNumber} <State value={result.checks[0].state} /></strong> : t("empty")}</div>
        <div><span><GitMerge />{t("main")}</span>{latest ?
          <strong><code>{latest.candidate.mergeCommit.slice(0, 12)}</code> <State value={latest.phase} /></strong> : t("waiting")}</div>
        <div><span><Boxes />{t("latestArtifact")}</span>{artifact ?
          <strong>{artifact.input.destination.repository} <code>{artifact.manifestDigest.slice(7, 19)}</code></strong> : t("empty")}</div>
      </div>
      {latest?.handoff && result.enrollment?.target && <>
        <h3><Boxes aria-hidden />{t("hosting")}</h3>
        <dl className={styles.properties}>
          <dt>{t("target")}</dt><dd>{result.enrollment.target.applicationId} / {result.enrollment.target.deploymentId} / {result.enrollment.target.component}</dd>
          <dt>{t("generation")}</dt><dd>{latest.handoff.sourceGeneration} → {latest.handoff.generation} · <State value={latest.phase} /></dd>
          {latest.handoff.operationId && <><dt>{t("operation")}</dt><dd>{latest.handoff.operationId}</dd>
            <dt>{t("revision")}</dt><dd>{latest.handoff.applicationRevisionId}</dd></>}
        </dl>
      </>}
      <h3><CheckCheck aria-hidden />{t("checks")}</h3>
      {!result.checks.length && <p>{t("empty")}</p>}
      {result.checks.map((check) => <div key={check.runId}>
        <div className={styles.line}>
          <strong>MR #{check.changeNumber}</strong><State value={check.state} />
          <code title={check.headCommit}>{check.headCommit.slice(0, 12)}</code>
          <time dateTime={check.updatedAt}>{date(check.updatedAt)}</time>
          <Button variant="ghost" disabled={pending} onClick={() => log?.id === check.runId ? setLog(undefined) : void load(check.runId)}
            aria-expanded={log?.id === check.runId}>{t("logs")}</Button>
        </div>
        {log?.id === check.runId && <div className={styles.log}>
          <code>{check.runId}</code>{log.truncated && <p>{t("expired")}</p>}
          <pre>{log.content || t("noLog")}</pre>
          {log.next !== null && <Button onClick={() => void load(log.id, log.next ?? 0)}>{t("next")}</Button>}
        </div>}
      </div>)}
      <h3><GitMerge aria-hidden />{t("main")}</h3>
      {!result.deliveries.length && <p>{result.enrollment ? t("waiting") : t("disabled")}</p>}
      {result.deliveries.map((item) => <details key={item.candidate.runId}>
        <summary><strong>MR #{item.candidate.changeNumber}</strong> · <code>{item.candidate.mergeCommit.slice(0, 12)}</code> · <State value={item.phase} /> · {t("attempt", { count: item.attempt })}</summary>
        <dl className={styles.properties}>
          <dt>{t("run")}</dt><dd>{item.candidate.runId}</dd>
          <dt>{t("merge")}</dt><dd>{item.candidate.mergeCommit}</dd>
          <dt>{t("observed")}</dt><dd>{date(item.observedAt)}</dd>
          {item.artifact && <><dt>{t("digest")}</dt><dd>{item.artifact.manifestDigest}</dd></>}
        </dl>
      </details>)}
      <h3><Boxes aria-hidden />{t("artifacts")}</h3>
      {!result.artifacts.length && <p>{t("noArtifact")}</p>}
      {result.artifacts.map((version) => <details key={version.id}>
        <summary><strong>{version.input.destination.repository}</strong> · <code>{version.manifestDigest.slice(0, 23)}</code></summary>
        <dl className={styles.properties}>
          <dt>{t("digest")}</dt><dd>{version.manifestDigest}</dd>
          <dt>{t("merge")}</dt><dd>{version.input.mergeCommit}</dd>
          <dt>{t("run")}</dt><dd>{version.input.runId}</dd>
          <dt>{t("version")}</dt><dd>{version.id}</dd>
        </dl>
      </details>)}
    </>}
  </section>;
}

function DeploymentTargets({ routes, tenant, credential }: Pick<Props, "routes" | "tenant" | "credential">) {
  const t = useTranslations("PipelineConsole");
  const expire = useExpireEffectiveCredential();
  const [targets, setTargets] = useState<Location[]>();
  const [problem, setProblem] = useState<Notice>();
  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(() => { controller.abort(); setProblem("unavailable"); }, 30000);
    void registrationClient(tenant, credential, controller.signal, routes).targets().then((values) => {
      if (!controller.signal.aborted) setTargets(values);
    }).catch((error) => {
      if (controller.signal.aborted) return;
      if (error instanceof HttpProblem && error.status === 401) expire(credential);
      setProblem(error instanceof HttpProblem && [401, 403].includes(error.status) ? "denied" : "unavailable");
    }).finally(() => clearTimeout(timer));
    return () => { clearTimeout(timer); controller.abort(); };
  }, [credential, expire, routes, tenant]);
  if (problem) return <Alert status="warning">{t(problem)}</Alert>;
  if (!targets) return <p role="status">{t("loadingWorkspace")}</p>;
  if (!targets.length) return <p>{t("noTargets")}</p>;
  return <section aria-label={t("hosting")}>
    {targets.map((item) => <div className={styles.route} key={item.deploymentId + "/" + item.component}>
      <strong>{item.applicationId}</strong>
      <code>{item.deploymentId} / {item.component}</code>
      <Badge status="success">{t("generation")} {item.generation}</Badge>
    </div>)}
  </section>;
}
