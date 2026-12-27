"use client";

import { useCallback, useEffect, useId, useRef, useState, type RefObject } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ArrowLeft, CheckCircle2, GitBranch, ListChecks, LockKeyhole, RefreshCw, ShieldCheck, Workflow } from "lucide-react";
import { Alert, Badge, Button, Dialog, FormField, Input, Skeleton, Spinner, Typography, UserReference } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { activationIssue, type Graph } from "../domain/releaseGraph";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  enforceReleasePermissions, participantRoles, releaseActions, releaseFlow, releasePermissions,
  type Command, type ReleaseFlow, type ReleasePermissions
} from "../repositories/releaseFlow";
import { ReleaseCanvas, template } from "./ReleaseCanvas";
import styles from "./ReleaseComposer.module.css";

type Props = {
  project: ResourceChoice; pipelines: ResourceChoice[]; credential: string; routes: DeliveryRoutes;
  salesClosed: boolean; onBack: () => void; onExpired: (credential: string) => void;
};
type EnforcementIntent = { version: number; key: string };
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
  const [permissionsOpen, setPermissionsOpen] = useState(false);
  const [enforcement, setEnforcement] = useState<EnforcementIntent>();
  const request = useRef<AbortController | undefined>(undefined);
  const header = useRef<HTMLElement>(null);
  const deny = useCallback((status: number) => {
    setEnforcement(undefined);
    setPermissionsOpen(false);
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
      setPermissionsOpen(false);
      setProblem("unavailable");
      setPending(false);
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const result = await releaseFlow(routes, project.id, credential, controller.signal, change);
      if (controller.signal.aborted) return;
      setEnforcement((last) => last?.version === result.version ? last : undefined);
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
        setPermissionsOpen(false);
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
  function dismissIntent() {
    if (intent === "reload") setPermissionsOpen(false);
    setIntent(undefined);
    setReason("");
  }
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
        {flow && <Button variant="ghost" size="small" data-action="preview-permissions" aria-haspopup="dialog"
          disabled={pending} onClick={() => setPermissionsOpen(true)}><ShieldCheck aria-hidden />{t("preview.title")}</Button>}
        {flow && permissionsOpen && !intent && <PermissionPreview flow={flow} project={project} credential={credential}
          routes={routes} pending={pending} dirty={!!draft} editable={editable && !locked}
          retryKey={enforcement?.version === flow.version ? enforcement.key : undefined} onIntent={setEnforcement}
          header={header} onDenied={deny} onReload={() => replace("reload")} onClose={() => setPermissionsOpen(false)} />}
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
    {intent && <Dialog open title={t(intent)} closeLabel={t("dismiss")} onClose={dismissIntent}
      fallbackFocusRef={header} size={showImpact ? "wide" : "default"}
      footer={<>
        <Button variant="secondary" onClick={dismissIntent}>{t("dismiss")}</Button>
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

type PermissionView = ReleasePermissions | "loading" | "changed" | "unavailable" | "unknown" | "applied";

function PermissionPreview({ flow, project, credential, routes, pending, dirty, editable, retryKey, onIntent, header, onDenied, onReload, onClose }:
  Pick<Props, "project" | "credential" | "routes"> & {
    flow: ReleaseFlow; pending: boolean; dirty: boolean; editable: boolean; header: RefObject<HTMLElement | null>;
    retryKey?: string; onIntent(intent: EnforcementIntent | undefined): void;
    onDenied(status: number): void; onReload(): void; onClose(): void;
  }) {
  const t = useTranslations("ReleaseFlow.preview");
  const [preview, setPreview] = useState<PermissionView>("loading");
  const [confirmation, setConfirmation] = useState<string>();
  const [posting, setPosting] = useState(false);
  const request = useRef<AbortController | undefined>(undefined);
  const [enforced, setEnforced] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const id = useId();

  const query = useCallback((submission?: { confirmProjectId: string; key: string }) => {
    if (request.current || pending) return;
    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    const failure = () => enforced ? "applied" : submission ? "unknown" : "unavailable";
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setPosting(false);
      setConfirmation(undefined);
      setPreview(failure());
    }, 30000);
    signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    const operation = submission
      ? enforceReleasePermissions(routes, flow, credential, signal, submission.confirmProjectId, submission.key)
      : releasePermissions(routes, flow, credential, signal);
    return operation.then((result) => {
      if (signal.aborted) return;
      if (result === "ENFORCED") {
        onIntent(undefined);
        setEnforced(true);
        setPosting(false);
        setConfirmation(undefined);
        setPreview("loading");
        return;
      }
      if (result !== "changed" && result.mode === "ENFORCED") {
        setEnforced(true);
        onIntent(undefined);
      }
      // A failed or stale read cannot undo an acknowledged switch.
      setPreview(result !== "changed" && enforced && result.mode === "PREVIEW" ? "applied" : result);
    }, (error: unknown) => {
      if (signal.aborted) return;
      setPosting(false);
      setConfirmation(undefined);
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) onDenied(status);
      else if (status === 409) {
        onIntent(undefined);
        setPreview("changed");
      } else setPreview(failure());
    }).finally(() => {
      clearTimeout(timeout);
      if (request.current === controller) request.current = undefined;
    });
  }, [credential, enforced, flow, onDenied, onIntent, pending, routes]);

  useEffect(() => {
    if (preview === "loading") void query();
  }, [preview, query]);
  useEffect(() => () => {
    request.current?.abort();
    request.current = undefined;
  }, []);

  const loading = pending || preview === "loading";
  const result = !loading && typeof preview === "object" ? preview : undefined;
  const mode = enforced ? "ENFORCED" : result?.mode;
  const eligible = editable && !dirty && mode === "PREVIEW" && result?.currentGranted &&
    result.permissions.some((entry) => entry.action === "devops.release.activate" && entry.granted);
  const confirming = !!eligible && confirmation !== undefined;
  const canSubmit = confirming && !posting && confirmation === flow.projectId && confirmation === project.id;
  useEffect(() => {
    if (confirming) input.current?.focus();
    else if (document.activeElement === document.body) (trigger.current ?? refresh.current)?.focus();
  }, [confirming]);
  function submit() {
    if (!canSubmit || request.current) return;
    // A retry after a lost response uses the same key and requires a fresh confirmation.
    const key = retryKey ?? requestToken("console-");
    onIntent({ version: flow.version, key });
    setPosting(true);
    void query({ confirmProjectId: confirmation, key });
  }
  function dismiss() {
    if (posting) return;
    if (confirming) setConfirmation(undefined);
    else onClose();
  }

  const grant = (value?: boolean) => <dd>
    {value === undefined ? <Skeleton /> : value ? <><CheckCircle2 aria-hidden />{t("granted")}</>
      : <><LockKeyhole aria-hidden />{t("notGranted")}</>}
  </dd>;
  const original = <section>
    <h3>{t(mode === "ENFORCED" ? "previous" : "current")}</h3>
    <dl><div data-current-action={result?.currentAction} data-granted={result?.currentGranted}>
      <dt>{!result ? <Skeleton /> : result.currentAction === "devops.pipeline.activate"
        ? t("pipelines", { count: result.pipelineCount }) : t("create")}</dt>
      {grant(result?.currentGranted)}
    </div></dl>
  </section>;
  return <div className={styles.permissionDialog} onKeyDownCapture={(event) => {
    if (event.key !== "Escape" || (!confirming && !posting) || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Dialog open title={t(confirming ? "confirmTitle" : "title")} closeLabel={t(confirming ? "cancelSwitch" : "close")}
      onClose={dismiss} busy={posting} fallbackFocusRef={header} footer={confirming ? <>
        <Button variant="secondary" disabled={posting} onClick={dismiss}>{t("back")}</Button>
        <Button variant="danger" data-confirm="enforce-permissions" loading={posting} disabled={!canSubmit}
          onClick={submit}>{t("confirm")}</Button>
      </> : eligible ? <Button ref={trigger} data-action="enforce-permissions"
        onClick={() => setConfirmation("")}>{t("enforce")}</Button> : undefined}>
      <div className={styles.preview} data-release-permissions={posting ? "saving" : confirming ? "confirm" : loading ? "loading" : result ? "ready" : preview}
        data-permission-mode={mode} aria-busy={loading || posting}>
        <div className={styles.info}>
          <div>
            <div className={styles.permissionMode}>
              <strong>{project.name}</strong>
              {mode && <Badge status={mode === "ENFORCED" ? "info" : "neutral"}>{t(mode)}</Badge>}
            </div>
            <p>{flow.version ? t("saved", { version: flow.version }) : t("empty")}</p>
          </div>
          {!confirming && (loading || preview !== "changed") && <Button ref={refresh} variant="ghost" size="small" data-action="refresh-permissions"
            onClick={() => setPreview("loading")} aria-disabled={loading} aria-label={t(loading ? "loading" : "refresh")} title={t("refresh")}>
            {loading ? <Spinner /> : <RefreshCw aria-hidden />}<span>{t("refresh")}</span>
          </Button>}
        </div>
        {confirming ? <>
          <Alert status="warning">{t("impact")}</Alert>
          <p>{t("prepare")}</p>
          <div className={styles.projectId}>{t("projectId")} <code>{project.id}</code></div>
          <FormField id={id} label={t("typeId")} hint={t("exact")}>
            <Input ref={input} id={id} name="confirm-project-id" required value={confirmation} disabled={posting}
              autoCapitalize="none" autoCorrect="off" spellCheck={false} autoComplete="off" aria-describedby={id + "-hint"}
              onChange={(event) => setConfirmation(event.currentTarget.value)} />
          </FormField>
        </> : !loading && preview === "changed" ? <>
          <p role="alert">{t("changed")}</p>
          <Button variant="secondary" size="small" data-action="reload-flow" onClick={() => { setPreview("loading"); onReload(); }}>{t("reload")}</Button>
        </> : !loading && typeof preview === "string" ? <p role="alert">{t(preview)}</p> : <>
          {mode !== "ENFORCED" && original}
          <section>
            <h3>{t("mine")}</h3>
            {mode ? <p>{t(mode === "ENFORCED" ? "enforcedScope" : "scope")}</p> : <Skeleton />}
            <dl>{releaseActions.map((action, index) => {
              const entry = result?.permissions[index];
              return <div key={action} data-permission={entry?.action} data-granted={entry?.granted}>
                <dt>{t(action)}</dt>{grant(entry?.granted)}
              </div>;
            })}</dl>
          </section>
          {mode === "ENFORCED" && original}
          {mode === "PREVIEW" && dirty && <p role="status">{t("dirty")}</p>}
        </>}
      </div>
    </Dialog>
  </div>;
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
