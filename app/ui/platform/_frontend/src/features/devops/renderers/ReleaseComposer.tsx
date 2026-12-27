"use client";

import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ArrowLeft, CheckCircle2, GitBranch, ListChecks, LockKeyhole, RefreshCw, ShieldCheck, Workflow } from "lucide-react";
import { Alert, Badge, Button, Dialog, FormField, Input, Skeleton, Spinner, Typography, UserReference } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { activationIssue, type Graph } from "../domain/releaseGraph";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  participantRoles, releaseActions, releaseFlow, releasePermissions, type Command, type ReleaseFlow, type ReleasePermissions
} from "../repositories/releaseFlow";
import { ReleaseCanvas, template } from "./ReleaseCanvas";
import styles from "./ReleaseComposer.module.css";

type Props = {
  project: ResourceChoice; pipelines: ResourceChoice[]; credential: string; routes: DeliveryRoutes;
  salesClosed: boolean; onBack: () => void; onExpired: (credential: string) => void;
};
type Failure = "denied" | "changed" | "invalid" | "unavailable";
type Decision = Exclude<Command["action"], "SAVE">;
type Intent = Decision | "back" | "reload" | "parallel" | "conditional";

function commands(flow: ReleaseFlow): Decision[] {
  switch (flow.state) {
    case "EMPTY": return [];
    case "DRAFT": return ["ACTIVATE"];
    case "ARMED": return ["DEACTIVATE", "START"];
    case "WAITING_APPROVAL": return ["CANCEL", "REJECT", "APPROVE"];
    case "APPROVED": return ["CANCEL", "RELEASE"];
    case "RELEASING": return [];
    default: return ["RESET"];
  }
}

function command(flow: ReleaseFlow, action: Decision, reason: string): Command {
  switch (action) {
    case "START": return { action, inputs: flow.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId: runId! })) };
    case "APPROVE": case "CANCEL": case "REJECT": return { action, digest: flow.digest!, reason };
    case "RELEASE": return { action, digest: flow.digest! };
    default: return { action };
  }
}

export default function ReleaseComposer({ project, pipelines, credential, routes, salesClosed, onBack, onExpired }: Props) {
  const t = useTranslations("ReleaseFlow");
  const [flow, setFlow] = useState<ReleaseFlow>();
  const [draft, setDraft] = useState<Graph>();
  const [intent, setIntent] = useState<Intent>();
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(true);
  const [problem, setProblem] = useState<Failure>();
  const [saved, setSaved] = useState(false);
  const request = useRef<AbortController | undefined>(undefined);
  const header = useRef<HTMLElement>(null);
  const deny = useCallback((status: number) => {
    setFlow(undefined);
    setDraft(undefined);
    setSaved(false);
    setProblem("denied");
    if (status === 401) onExpired(credential);
  }, [credential, onExpired]);
  const sync = useCallback(async (change?: Command & { expectedVersion: number }) => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setProblem("unavailable");
      setPending(false);
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const result = await releaseFlow(routes, project.id, credential, controller.signal, change);
      if (controller.signal.aborted) return;
      setFlow(result);
      setDraft(undefined);
      setSaved(change?.action === "SAVE");
      setProblem(undefined);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403 || status === 404) {
        deny(status);
      } else {
        setProblem(status === 409 ? "changed" : status === 400 || status === 422 ? "invalid" : "unavailable");
      }
    } finally {
      clearTimeout(timeout);
      if (!controller.signal.aborted) {
        request.current = undefined;
        setPending(false);
      }
    }
  }, [credential, deny, project.id, routes]);

  useEffect(() => {
    header.current?.focus();
    void sync();
    return () => { request.current?.abort(); request.current = undefined; };
  }, [sync]);

  const editing = flow?.state === "EMPTY" || flow?.state === "DRAFT";
  const graph = draft ?? flow?.graph ?? template(pipelines, false);
  const locked = pending || problem === "changed" || problem === "unavailable";
  const editable = editing && !salesClosed;
  const issue = activationIssue(graph) ?? (graph.nodes.some((n) => n.pipelineId && !pipelines.some((p) => p.id === n.pipelineId))
    ? "bindings" : undefined);
  const sources = graph.nodes.filter((n) => n.kind === "VERIFY");
  const ready = flow?.candidates.length === sources.length && flow.candidates.every((c) => c.phase === "PUBLISHED");
  const canPause = flow?.candidates.every((c) => ["NONE", "DEPLOYED", "ROLLED_BACK", "SUPERSEDED"].includes(c.phase));
  const allowed = (action: Decision) => {
    if (locked || !flow || (salesClosed && !["CANCEL", "RESET", "DEACTIVATE"].includes(action))) return false;
    if (action === "ACTIVATE") return flow.state === "DRAFT" && !draft && !issue;
    if (action === "START") return ready;
    if (action === "DEACTIVATE") return canPause;
    return true;
  };
  function edit(next: Graph) {
    if (locked || !editable) return;
    setDraft(next);
    setSaved(false);
    setProblem(undefined);
  }
  function run(action: Intent | "SAVE") {
    setIntent(undefined);
    setReason("");
    if (action === "back") return onBack();
    if (action === "parallel" || action === "conditional") return edit(template(pipelines, action === "conditional"));
    if (action === "reload") {
      setPending(true);
      setSaved(false);
      void sync();
    } else if (flow && !locked) {
      setPending(true);
      setSaved(false);
      const body: Command = action === "SAVE" ? { action, graph } : command(flow, action, reason.trim());
      void sync({ ...body, expectedVersion: flow.version });
    }
  }
  const replace = (action: "back" | "reload" | "parallel" | "conditional") =>
    draft || (flow?.graph && (action === "parallel" || action === "conditional")) ? setIntent(action) : run(action);
  const note = intent === "APPROVE" || intent === "REJECT" || intent === "CANCEL";
  const showImpact = note || intent === "START" || intent === "RELEASE";
  const invalidNote = !reason.trim() || Array.from(reason.trim()).length > 240 || /\p{Cc}/u.test(reason.trim());
  const tone = flow?.state === "SUCCEEDED" || flow?.state === "APPROVED" ? "success" :
    flow && ["BLOCKED", "FAILED", "REJECTED", "EXPIRED"].includes(flow.state) ? "danger" : editing ? "neutral" : "info";
  return <section className={styles.composer} data-release-state={flow?.state} aria-label={t("title")} aria-busy={pending}>
    <header ref={header} tabIndex={-1} className={styles.header}>
      <div className={styles.line}>
        <Button variant="ghost" size="small" data-action="back" disabled={pending && !!flow}
          onClick={() => replace("back")}><ArrowLeft aria-hidden />{t("back")}</Button>
        <Typography.Title level={3} as="h2">{t("title")}</Typography.Title>
        <span>{project.name}</span>
        {flow && <Badge status={tone}>{t(`state.${flow.state}`)}{flow.version > 0 && ` · v${flow.version}`}</Badge>}
      </div>
      <div className={styles.line}>
        {saved && <span role="status"><CheckCircle2 aria-hidden />{t("saved")}</span>}
        {draft && <span>{t("unsaved")}</span>}
        {flow && <PermissionPreview key={flow.version} flow={flow} project={project} credential={credential}
          routes={routes} pending={pending} header={header} onDenied={deny} onReload={() => replace("reload")} />}
        <Button variant="ghost" size="small" data-action="refresh" disabled={pending} onClick={() => replace("reload")}>
          {pending ? <Spinner /> : <RefreshCw aria-hidden />}{t("refresh")}</Button>
        {editable && <Button size="small" variant="secondary" data-action="SAVE"
          disabled={locked || !graph.nodes.length || (!!flow?.graph && !draft)} onClick={() => run("SAVE")}>{t("SAVE")}</Button>}
        {flow && commands(flow).map((action) => <Button key={action} size="small" data-action={action} disabled={!allowed(action)}
          variant={action === "REJECT" ? "danger" : ["CANCEL", "DEACTIVATE"].includes(action) ? "secondary" : "primary"}
          onClick={() => setIntent(action)}>{t(action)}</Button>)}
      </div>
    </header>
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {flow && <>
      {editing ? <div className={styles.templates}>
        {editable && <div className={styles.line}>
          <span>{t("templates")}</span>
          <Button size="small" variant="secondary" data-template="parallel" disabled={locked} onClick={() => replace("parallel")}>
            <Workflow aria-hidden />{t("parallel")}</Button>
          <Button size="small" variant="secondary" data-template="conditional" disabled={locked} onClick={() => replace("conditional")}>
            <GitBranch aria-hidden />{t("conditional")}</Button>
        </div>}
        <span role="status">{t(issue ?? (flow.state === "EMPTY" || draft ? "saveFirst" : "ready"))}</span>
      </div> : <p role="status">{t(flow.state === "ARMED" && ready ? "readyBatch" : `guidance.${flow.state}`)}</p>}
      <div inert={locked || undefined}>
        <ReleaseCanvas key={flow.version} graph={graph} state={flow.state} editable={editable} onChange={edit}
          pipelines={pipelines} steps={flow.steps} />
      </div>
      {!editing && <Batch flow={flow} />}
    </>}
    {intent && <Dialog open title={t(intent)} closeLabel={t("dismiss")} onClose={() => { setIntent(undefined); setReason(""); }}
      fallbackFocusRef={header} size={showImpact ? "wide" : "default"}
      footer={<>
        <Button variant="secondary" onClick={() => { setIntent(undefined); setReason(""); }}>{t("dismiss")}</Button>
        <Button variant={intent === "CANCEL" || intent === "REJECT" ? "danger" : "primary"}
          data-confirm={intent} disabled={note && invalidNote} onClick={() => run(intent)}>
          {intent === "parallel" || intent === "conditional" ? t("useTemplate") : intent === "back" ? t("discard") : t(intent)}
        </Button>
      </>}>
      <p className={styles.explanation}>{t(`confirmHint.${intent}`)}</p>
      {flow && showImpact && <Impact flow={flow} />}
      {note && <FormField label={t("reason")} hint={t("reasonHint")}>
        <Input name="release-reason" autoComplete="off" value={reason} required onChange={(e) => setReason(e.currentTarget.value)} />
      </FormField>}
    </Dialog>}
  </section>;
}

function PermissionPreview({ flow, project, credential, routes, pending, header, onDenied, onReload }:
  Pick<Props, "project" | "credential" | "routes"> & {
    flow: ReleaseFlow; pending: boolean; header: RefObject<HTMLElement | null>; onDenied(status: number): void; onReload(): void;
  }) {
  const t = useTranslations("ReleaseFlow.preview");
  const [preview, setPreview] = useState<ReleasePermissions | "loading" | "changed" | "unavailable">();
  const request = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  function close() {
    request.current?.abort();
    request.current = undefined;
    setPreview(undefined);
  }
  async function read() {
    if (request.current || pending) return;
    const controller = new AbortController();
    request.current = controller;
    setPreview("loading");
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setPreview("unavailable");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const result = await releasePermissions(routes, flow, credential, controller.signal);
      if (!controller.signal.aborted) setPreview(result);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) onDenied(status);
      else setPreview(status === 409 ? "changed" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (request.current === controller) request.current = undefined;
    }
  }
  const result = typeof preview === "object" ? preview : undefined;
  const loading = preview === "loading";
  const grant = (value?: boolean) => <dd>
    {value === undefined ? <Skeleton /> : value ? <><CheckCircle2 aria-hidden />{t("granted")}</>
      : <><LockKeyhole aria-hidden />{t("notGranted")}</>}
  </dd>;
  return <>
    <Button variant="ghost" size="small" data-action="preview-permissions" aria-haspopup="dialog"
      disabled={pending} onClick={read}><ShieldCheck aria-hidden />{t("title")}</Button>
    {preview && <Dialog open title={t("title")} closeLabel={t("close")} onClose={close} fallbackFocusRef={header}>
      <div className={styles.preview} data-release-permissions={typeof preview === "object" ? "ready" : preview} aria-busy={loading}>
        <div className={styles.info}>
          <div><strong>{project.name}</strong>
            <p>{flow.version ? t("saved", { version: flow.version }) : t("empty")}</p>
          </div>
          {preview !== "changed" && <Button variant="ghost" size="small" data-action="refresh-permissions"
            onClick={read} aria-disabled={loading} aria-label={t(loading ? "loading" : "refresh")} title={t("refresh")}>
            {loading ? <Spinner /> : <RefreshCw aria-hidden />}<span>{t("refresh")}</span>
          </Button>}
        </div>
        {preview === "changed" ? <>
          <p role="alert">{t("changed")}</p>
          <Button variant="secondary" size="small" data-action="reload-flow"
            onClick={() => { close(); onReload(); }}>{t("reload")}</Button>
        </> : preview === "unavailable" ? <p role="alert">{t("unavailable")}</p> : <>
          <section>
            <h3>{t("current")}</h3>
            <dl><div data-current-action={result?.currentAction} data-granted={result?.currentGranted}>
              <dt>{!result ? <Skeleton /> : result.currentAction === "devops.pipeline.activate"
                ? t("pipelines", { count: result.pipelineCount }) : t("create")}</dt>
              {grant(result?.currentGranted)}
            </div></dl>
          </section>
          <section>
            <h3>{t("mine")}</h3>
            <p>{t("scope")}</p>
            <dl>{releaseActions.map((action, index) => {
              const entry = result?.permissions[index];
              return <div key={action} data-permission={entry?.action} data-granted={entry?.granted}>
                <dt>{t(action)}</dt>{grant(entry?.granted)}
              </div>;
            })}</dl>
          </section>
        </>}
      </div>
    </Dialog>}
  </>;
}

function Impact({ flow }: { flow: ReleaseFlow }) {
  const t = useTranslations("ReleaseFlow");
  return <section className={styles.impact} aria-label={t("scope")}>
    <strong>{t("scope")} · {flow.candidates.length}</strong>
    {flow.candidates.map((item) => <div key={item.pipelineId} className={styles.impactRow}>
      <strong>{item.repository}</strong>
      <span>{t("target")} · {[item.applicationId, item.deploymentId].filter(Boolean).join(" / ") || t("unspecified")}</span>
      {item.manifestDigest && <details>
        <summary>{t("manifestDigest")} · {item.manifestDigest.slice(0, 19)}…{item.manifestDigest.slice(-6)}</summary>
        <code>{item.manifestDigest}</code>
      </details>}
    </div>)}
    {flow.digest && <div className={styles.digest}>{t("digest")} · <code>{flow.digest}</code></div>}
  </section>;
}

function Batch({ flow }: { flow: ReleaseFlow }) {
  const t = useTranslations("ReleaseFlow");
  const phase = useTranslations("PipelineConsole");
  const locale = useLocale();
  return <section className={styles.batch} aria-label={t("batch")}>
    <div className={styles.line}>
      <ListChecks aria-hidden /><strong>{t(flow.digest ? "frozen" : "batch")}</strong>
      {flow.expiresAt && ["WAITING_APPROVAL", "APPROVED"].includes(flow.state) &&
        <span>{t("expires")} <time dateTime={flow.expiresAt}>{new Date(flow.expiresAt).toLocaleString(locale)}</time></span>}
    </div>
    {participantRoles.some((role) => flow[role]) && <div className={styles.people}>
      {participantRoles.map((role) => {
        const userId = flow[role];
        if (!userId) return null;
        const username = flow.actors?.find((actor) => actor.id === userId)?.username;
        return <div key={role}><span>{t(role)}</span>
          <UserReference label={t(role)} username={username} userId={userId} />
        </div>;
      })}
    </div>}
    {flow.reason && <p className={styles.reason}><span>{t("reason")}</span><bdi>{flow.reason}</bdi></p>}
    {flow.digest && <details><summary>{t("digest")} · {flow.digest.slice(0, 19)}…</summary><code>{flow.digest}</code></details>}
    {!flow.candidates.length && <p>{t("waiting")}</p>}
    {flow.candidates.map((c) => <details key={c.pipelineId} data-pipeline-id={c.pipelineId}>
      <summary><span className={styles.candidate}>
        <strong>{c.repository}</strong>
        <span>{c.pipelineId}</span>
        <span>{[c.applicationId, c.deploymentId].filter(Boolean).join(" / ") || "—"}</span>
        <Badge status={c.phase.endsWith("FAILED") ? "danger" : ["PUBLISHED", "DEPLOYED"].includes(c.phase) ? "success" : "neutral"}>
          {c.phase === "NONE" ? t("waiting") : phase(c.phase)}</Badge>
      </span></summary>
      <dl>{(["runId", "mergeCommit", "manifestDigest", "attempt", "generation"] as const).map((key) =>
        c[key] !== undefined && <div key={key}><dt>{t(key)}</dt><dd>{c[key]}</dd></div>)}</dl>
    </details>)}
  </section>;
}
