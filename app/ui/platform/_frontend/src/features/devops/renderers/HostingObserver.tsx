"use client";

import { useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw, ScanEye, TriangleAlert } from "lucide-react";
import { Badge, Button, Dialog, FormField, Input, Spinner, Table } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { planTime } from "../domain/requirement";
import type { DeliveryRoutes, Timeline } from "../repositories/delivery";
import { hostingObserver, validExpiry, type HostingGrant, type HostingOperation } from "../repositories/hostingObserver";
import { useBoundaryClock } from "./useBoundaryClock";
import styles from "./PipelineConsole.module.css";

type Props = {
  routes: DeliveryRoutes; project: string; tenant: string; credential: string; salesClosed: boolean; pending: boolean;
  target: NonNullable<NonNullable<Timeline["enrollment"]>["target"]>;
};
type Consent = "BIND" | "REVOKE";
type State = HostingGrant | "loading" | "denied" | "changed" | "unknown" | "unavailable";

function UTC({ at }: { at: string }) {
  return <time dateTime={at} title={at}>{at.slice(0, 10)} <span>{at.slice(11, 19)} UTC</span></time>;
}

function proposedExpiry(retry?: string) {
  const now = Date.now();
  return retry && validExpiry(retry, now) ? retry.slice(0, 19) : new Date(now + 3600000).toISOString().slice(0, 19);
}

export function HostingObserver({ routes, project, tenant, credential, salesClosed, pending, target }: Props) {
  const t = useTranslations("PipelineConsole.hostingObserver");
  const phase = useTranslations("DeploymentPhase");
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<State>();
  const [progress, setProgress] = useState<"loading" | "checking" | "saving">();
  const [confirm, setConfirm] = useState<Consent>();
  const [until, setUntil] = useState("");
  const field = useId();
  const request = useRef<AbortController | null>(null);
  const intent = useRef<{ action: Consent; signature: string; key: string } | undefined>(undefined);
  const cancel = useRef<HTMLButtonElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const result = useRef<HTMLElement>(null);
  const restoring = useRef(false);
  const grant = typeof state === "object" ? state : undefined;
  const expiry = planTime(until.replace(/\.0+$/, "")) ?? "";
  const proposed = grant?.status === "UNBOUND" && expiry ? Date.parse(expiry) : undefined;
  const now = useBoundaryClock(grant, proposed && proposed - 86400000,
    grant?.expiresAt ? Date.parse(grant.expiresAt) : proposed);
  const elapsed = grant?.status === "ACTIVE" && !!grant.expiresAt && Date.parse(grant.expiresAt) <= now;
  const status = elapsed ? "EXPIRED" : grant?.status;
  const foreign = !!grant?.projectId && grant.projectId !== project;
  const canBind = status === "UNBOUND" && !salesClosed;
  const canRevoke = !foreign && (status === "ACTIVE" || status === "INCOMPLETE" || status === "EXPIRED");
  const canCheck = !foreign && status === "ACTIVE";
  const observation = canCheck && !confirm && !progress ? grant?.observation : undefined;
  const different = grant && (grant.generation !== target.generation || grant.resourceVersion !== target.resourceVersion);
  const longTarget = target.deploymentId.length > 20 || target.applicationId.length + target.component.length > 22;
  const waiting = !!progress;
  const version = (v: { generation: number; resourceVersion: number }) => t("version", { generation: v.generation, version: v.resourceVersion });

  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (confirm) cancel.current?.focus();
    else if (restoring.current) {
      review.current?.focus();
      restoring.current = false;
    } else if (!waiting && state && document.activeElement === document.body) refresh.current?.focus();
    result.current?.scrollIntoView?.({ block: "nearest" });
  }, [state, confirm, waiting]);

  function dismiss() {
    if (progress === "saving") return;
    if (confirm) {
      restoring.current = true;
      setConfirm(undefined);
      return;
    }
    request.current?.abort();
    request.current = null;
    setProgress(undefined);
    setState(undefined);
  }

  async function run(action?: Consent | "CHECK") {
    if (request.current || pending) return;
    if (action === "CHECK" && !canCheck) return;
    if (action === "BIND" && (confirm !== action || !canBind || !validExpiry(expiry, now))) return;
    if (action === "REVOKE" && (confirm !== action || !canRevoke)) return;
    const controller = new AbortController();
    request.current = controller;
    const writing = action === "BIND" || action === "REVOKE";
    const failure = writing ? "unknown" : "unavailable";
    function finish(next: State) {
      setProgress(undefined);
      setConfirm(undefined);
      setState(next);
    }
    const timeout = setTimeout(() => {
      if (controller.signal.aborted || request.current !== controller) return;
      controller.abort();
      request.current = null;
      finish(failure);
    }, 20000);
    if (!grant) setState("loading");
    setProgress(writing ? "saving" : action ? "checking" : "loading");
    try {
      const query = (op?: HostingOperation) =>
        hostingObserver(routes, credential, project, target.deploymentId, salesClosed, controller.signal, op);
      let next: HostingGrant;
      if (grant && writing) {
        const signature = JSON.stringify([action, project, grant.installationId, target.deploymentId, action === "REVOKE"
          ? grant.bindingId : [grant.template.contentDigest, grant.generation, grant.resourceVersion, expiry]]);
        if (intent.current?.signature !== signature) intent.current = { action, signature, key: requestToken("observe-") };
        const key = intent.current.key;
        next = await query(action === "BIND" ? { action, grant, key, expiresAt: expiry } : { action, grant, key });
      } else next = await query(grant && action === "CHECK" ? { action, grant } : undefined);
      if (controller.signal.aborted) return;
      if (writing || (intent.current?.action === "BIND" && next.status !== "UNBOUND") ||
          (intent.current?.action === "REVOKE" && next.status === "UNBOUND")) intent.current = undefined;
      if (next.status === "UNBOUND") setUntil(proposedExpiry(intent.current && expiry));
      finish(next);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401 || code === 403) {
        intent.current = undefined;
        finish("denied");
        if (code === 401) expire(credential);
      } else finish(code === 409 ? "changed" : failure);
    } finally {
      clearTimeout(timeout);
      if (request.current === controller) request.current = null;
    }
  }

  const invalid = canBind && !validExpiry(expiry, now);
  return <div className={styles.delegation + " " + styles.hostingObserver} onKeyDownCapture={event => {
    if (event.key !== "Escape" || !confirm || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Button size="small" variant="ghost" aria-haspopup="dialog" data-action="hosting-observer" disabled={pending} onClick={() => void run()}>
      <ScanEye aria-hidden />{t("title")}
    </Button>
    {state && <Dialog open title={t("title")} closeLabel={t("close")} busy={progress === "saving"} onClose={dismiss}
      footer={confirm ? <>
        <Button variant="secondary" ref={cancel} disabled={waiting} onClick={dismiss}>{t("cancel")}</Button>
        <Button variant={confirm === "REVOKE" ? "danger" : "primary"} data-hosting-confirm={confirm}
          disabled={waiting || (confirm === "BIND" ? !canBind || invalid : !canRevoke)} onClick={() => void run(confirm)}>
          {confirm === "BIND" ? t("confirmBind") : t("confirmRevoke")}
        </Button>
      </> : canBind || canRevoke ? <>
        {canRevoke && <Button data-hosting-action="REVOKE" variant="secondary" ref={review} disabled={waiting} onClick={() => setConfirm("REVOKE")}>{t("revoke")}</Button>}
        {canCheck && <Button data-hosting-action="CHECK" disabled={waiting} onClick={() => void run("CHECK")}>{t("check")}</Button>}
        {canBind && <Button data-hosting-action="BIND" ref={review} disabled={waiting || invalid} onClick={() => setConfirm("BIND")}>{t("bind")}</Button>}
      </> : undefined}>
      <div className={styles.delegationBody} data-hosting-observer={progress ?? (typeof state === "string" ? state : status)}>
        <div className={styles.poolHeading}>
          <div className={styles.hostingTarget}>
            <strong title={target.deploymentId}>{target.deploymentId}</strong>
            <div title={target.applicationId + " / " + target.component}>{target.applicationId} / {target.component}</div>
          </div>
          {!confirm && <Button variant="ghost" size="large" iconOnly ref={refresh} aria-label={t("refresh")}
            data-hosting-action="REFRESH" disabled={waiting} onClick={() => void run()}><RefreshCw aria-hidden /></Button>}
        </div>
        {typeof state === "string" && <div className={styles.delegationNotice} role="status">
          {waiting ? <Spinner /> : <TriangleAlert aria-hidden />}{t(state)}
        </div>}
        {grant && status && <>
          <section className={styles.delegationScope}>
            <div className={styles.poolHeading}><strong>{t("scope")}</strong>
              {progress ? <span className={styles.delegationNotice} role="status"><Spinner />{t(progress)}</span> :
                <Badge status={status === "ACTIVE" ? "info" : status === "EXPIRED" || status === "INCOMPLETE" ? "warning" : "neutral"}>{t(status)}</Badge>}
            </div>
            <p>{t("limits")}</p>
            <dl className={styles.deliveryScope}>
              <div><dt>{t("account")}</dt><dd>{tenant}</dd></div>
              <div><dt>{t("project")}</dt><dd>{project}</dd></div>
              <div><dt>{t("source")}</dt><dd>{grant.sourcePrincipalId}</dd></div>
              {longTarget && <div><dt>{t("deployment")}</dt><dd>{confirm ? target.deploymentId : <Table.Identifier value={target.deploymentId} />}</dd></div>}
              {different && <div><dt>{t("registered")}</dt><dd>{version(target)}</dd></div>}
              <div><dt>{t("current")}</dt><dd><strong>{version(grant)}</strong></dd></div>
              {grant.expiresAt && <div><dt>{t("expires")}</dt><dd><UTC at={grant.expiresAt} /></dd></div>}
            </dl>
            {foreign && <p role="status">{t("foreign", { id: grant.projectId! })}</p>}
            {!foreign && (status === "EXPIRED" || status === "INCOMPLETE") && <p>{t("removeFirst")}</p>}
            {status === "REVOKED" && <p>{t("recheck")}</p>}
            {status === "UNBOUND" && salesClosed && <p>{t("closed")}</p>}
          </section>
          {canBind && !confirm && <FormField label={t("until")} id={field} hint={t("expiryHint")} error={invalid && t("expiryError")} replaceHintOnError>
            <Input name="hosting-expires-at" type="datetime-local" step="1" required value={until} id={field} disabled={waiting}
              aria-invalid={invalid} aria-describedby={field + (invalid ? "-error" : "-hint")} onChange={event => setUntil(event.target.value)} />
          </FormField>}
          {observation && <section className={styles.delegationScope} data-hosting-observation="" ref={result} aria-live="polite">
            <div className={styles.poolHeading}><strong>{t("observation")}</strong><Badge status="neutral">{phase(observation.phase)}</Badge></div>
            <p>{t("observedHint")}</p>
            <dl className={styles.deliveryScope}>
              <div><dt>{t("observed")}</dt><dd>{observation.observedGeneration}</dd></div>
              <div><dt>{t("revision")}</dt><dd>{observation.revisionId}</dd></div>
              <div><dt>{t("observedRevision")}</dt><dd>{observation.observedRevisionId ?? t("noRevision")}</dd></div>
              <div><dt>{t("checked")}</dt><dd><UTC at={observation.checkedAt} /></dd></div>
              <div><dt>{t("decision")}</dt><dd><Table.Identifier value={observation.decisionId} /></dd></div>
            </dl>
          </section>}
          <details className={styles.delegationDetails}>
            <summary>{t("references")}</summary>
            <dl className={styles.deliveryScope}>
              {longTarget && <div><dt>{t("target")}</dt><dd>{target.applicationId} / {target.component}</dd></div>}
              <div><dt>{t("installation")}</dt><dd><Table.Identifier value={grant.installationId} /></dd></div>
              {grant.bindingId && <div><dt>{t("binding")}</dt><dd><Table.Identifier value={grant.bindingId} /></dd></div>}
              <div><dt>{t("template")}</dt><dd>{grant.template.id} · v{grant.template.version}<br /><Table.Identifier value={grant.template.contentDigest} /></dd></div>
            </dl>
          </details>
          {confirm && <section className={styles.delegationScope} ref={result} role="alert">
            <strong>{t(confirm === "BIND" ? "bindQuestion" : "revokeQuestion")}</strong>
            {confirm === "BIND" ? <p>{t("expires")} · <UTC at={expiry} /></p> : <p>{t("revokeHint")}</p>}
            {invalid && <p>{t("expiryError")}</p>}
          </section>}
        </>}
      </div>
    </Dialog>}
  </div>;
}
