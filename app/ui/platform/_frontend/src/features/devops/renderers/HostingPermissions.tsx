"use client";

import { useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { KeyRound, RefreshCw, TriangleAlert } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes, Timeline } from "../repositories/delivery";
import { validExpiry } from "../repositories/hostingObserver";
import {
  canRevoke, hostingPermission, proposedScope, samePath, sameVersion,
  type Permit, type PermitCommand, type PermitScope, type Purpose
} from "../repositories/hostingPermissions";
import { expiryUTC, HostingExpiry, proposedExpiry, UTC } from "./HostingExpiry";
import { useBoundaryClock } from "./useBoundaryClock";
import styles from "./PipelineConsole.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; timeline: Timeline; salesClosed: boolean; pending: boolean;
};
type State = Permit | "loading" | "saving" | "denied" | "changed" | "unknown" | "unavailable";
type Review = { purpose: Purpose; command: PermitCommand };

function usePermission(purpose: Purpose, { credential, timeline, routes, salesClosed }: Props) {
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<State>("loading");
  const [until, setUntil] = useState("");
  const request = useRef<AbortController | null>(null);
  const intent = useRef<{ signature: string; key: string; expiry?: string } | undefined>(undefined);
  const grant = typeof state === "object" ? state : undefined;
  useEffect(() => () => request.current?.abort(), []);

  async function load(command?: PermitCommand) {
    if (request.current || (command && !grant)) return;
    const controller = new AbortController();
    request.current = controller;
    const failure = command ? "unknown" : "unavailable";
    const timeout = setTimeout(() => {
      if (request.current !== controller || controller.signal.aborted) return;
      controller.abort();
      request.current = null;
      setState(failure);
    }, 20000);
    setState(command ? "saving" : "loading");
    try {
      let write;
      if (command && grant) {
        const signature = JSON.stringify([grant.installationId, grant.deploymentId, command.action,
          command.action === "BIND" ? [command.template.contentDigest, command.scope] : command.bindingId]);
        if (intent.current?.signature !== signature) intent.current = {
          signature, key: requestToken("permit-"), expiry: command.action === "BIND" ? command.scope.expiresAt : undefined
        };
        write = { grant, command, key: intent.current.key, salesClosed };
      }
      const current = await hostingPermission(routes, credential, timeline, purpose, controller.signal, write);
      if (controller.signal.aborted) return;
      if (command || (intent.current?.expiry ? current.status !== "UNBOUND" : current.status === "UNBOUND")) intent.current = undefined;
      setUntil(current.status === "UNBOUND" ? proposedExpiry(intent.current?.expiry) : "");
      setState(current);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401 || code === 403) {
        intent.current = undefined;
        setState("denied");
        if (code === 401) expire(credential);
      } else setState(code === 409 ? "changed" : failure);
    } finally {
      clearTimeout(timeout);
      if (request.current === controller) request.current = null;
    }
  }

  function clear() {
    request.current?.abort();
    request.current = null;
    setUntil("");
    setState("loading");
  }

  return { purpose, grant, state, until, setUntil, load, clear };
}

function Scope({ grant, scope, tenant, full }: { grant: Permit; scope?: PermitScope; tenant: string; full: boolean }) {
  const t = useTranslations("PipelineConsole.hostingPermissions");
  const h = useTranslations("PipelineConsole.hostingObserver");
  const version = (v: Permit | PermitScope) => h("version", { generation: v.generation, version: v.resourceVersion });
  return <dl className={styles.deliveryScope}>
    <div><dt>{h("account")}</dt><dd>{tenant}</dd></div>
    <div><dt>{h("source")}</dt><dd>{grant.sourcePrincipalId}</dd></div>
    <div><dt>{h("deployment")}</dt><dd>{grant.deploymentId}</dd></div>
    <div><dt>{h("current")}</dt><dd>{version(grant)}<br />{grant.revisionId}</dd></div>
    {scope && <>
      <div><dt>{t("path")}</dt><dd>{scope.projectId} / {scope.pipelineId}</dd></div>
      <div><dt>{h("target")}</dt><dd>{scope.applicationId} / {scope.component}</dd></div>
      <div><dt>{t("repository")}</dt><dd>{scope.repository}</dd></div>
      <div><dt>{t("pin")}</dt><dd>{full ? <code>{scope.registryPin}</code> : <Table.Identifier value={scope.registryPin} />}</dd></div>
      {!sameVersion(grant, scope) && <div><dt>{t("original")}</dt><dd>{version(scope)}<br />{scope.revisionId}</dd></div>}
      {scope.sourceGeneration && <div><dt>{t("restore")}</dt><dd>{t("generation", { generation: scope.sourceGeneration })}<br />{scope.sourceRevisionId}</dd></div>}
      {scope.expiresAt && <div><dt>{h("expires")}</dt><dd><UTC at={scope.expiresAt} /></dd></div>}
    </>}
    {!full && <div><dt>{h("installation")}</dt><dd><Table.Identifier value={grant.installationId} /></dd></div>}
    {grant.bindingId && (!full || !scope) && <div><dt>{h("binding")}</dt><dd><Table.Identifier value={grant.bindingId} /></dd></div>}
  </dl>;
}

function PermissionRow({ row, props, locked, mismatch, onReview }: {
  row: ReturnType<typeof usePermission>; props: Props; locked: boolean; mismatch: boolean; onReview: (review: Review) => void;
}) {
  const { state, purpose, grant, until, setUntil } = row;
  const { timeline, salesClosed, tenant } = props;
  const title = useId();
  const t = useTranslations("PipelineConsole.hostingPermissions");
  const h = useTranslations("PipelineConsole.hostingObserver");
  const expiry = expiryUTC(until);
  const proposed = grant?.status === "UNBOUND" && expiry ? Date.parse(expiry) : undefined;
  const scope = grant?.scope;
  const now = useBoundaryClock(grant, proposed && proposed - 86400000, scope ? Date.parse(scope.expiresAt) : proposed);
  const foreign = scope && !samePath(timeline, scope);
  const { target, destination } = timeline.enrollment!;
  const outdated = grant && scope && (!sameVersion(grant, scope) || scope.applicationId !== target?.applicationId ||
    scope.component !== target.component || scope.repository !== destination.repository || scope.registryPin !== destination.registryPin);
  const status = grant?.status !== "ACTIVE" || !scope ? grant?.status :
    outdated ? "STALE" : Date.parse(scope.expiresAt) <= now ? "EXPIRED" : "ACTIVE";
  const draft = grant && status === "UNBOUND" && !salesClosed && !mismatch ? proposedScope(timeline, grant, expiry) : undefined;
  const invalid = !validExpiry(expiry, now);
  return <section className={styles.delegationScope} data-hosting-purpose={purpose} aria-labelledby={title}>
    <div className={styles.poolHeading}>
      <div className={styles.verificationHeading}>
        <strong id={title}>{t(purpose)}</strong>
        {status && <span data-hosting-status={status} aria-live="polite">
          <Badge status={status === "ACTIVE" ? "info" : status === "UNBOUND" || status === "REVOKED" ? "neutral" : "warning"}>
            {status === "STALE" ? t("STALE") : h(status)}
          </Badge>
        </span>}
      </div>
      <Button iconOnly variant="ghost" size="large" aria-label={t("refresh", { name: t(purpose) })} disabled={locked}
        data-permit-action="REFRESH" onClick={() => void row.load()}><RefreshCw aria-hidden /></Button>
    </div>
    {typeof state === "string" && <div role="status" className={styles.delegationNotice}>
      {state === "loading" || state === "saving" ? <Spinner /> : <TriangleAlert aria-hidden />}{h(state)}
    </div>}
    {grant && <>
      {foreign ? <p>{t("foreign")}</p> : <>
        {status === "UNBOUND" && (salesClosed ? <p>{h("closed")}</p> : !mismatch &&
          <p>{!destination.registryPin ? t("missingPin") : !draft ? t("missingReceipt") : purpose === "release" ?
            t("releaseHint") : t("rollbackHint", { generation: draft.sourceGeneration!, id: draft.sourceRevisionId! })}</p>)}
        {status === "ACTIVE" && scope && <p>{h("expires")} <UTC at={scope.expiresAt} /></p>}
        {status === "STALE" && <p>{t("staleHint")}</p>}
        {(status === "INCOMPLETE" || status === "EXPIRED") && <p>{h("removeFirst")}</p>}
        {status === "REVOKED" && <p>{h("recheck")}</p>}
        {draft && <HostingExpiry name="permit-expires-at" until={until} onChange={setUntil} invalid={invalid} disabled={locked} />}
        <div className={styles.verificationActions}>
          <details className={styles.delegationDetails}>
            <summary>{t("scope")}</summary>
            <Scope grant={grant} scope={scope ?? draft} tenant={tenant} full={false} />
          </details>
          {draft && <Button variant="secondary" data-permit-action="BIND" disabled={locked || invalid}
            onClick={() => onReview({ purpose, command: { action: "BIND", template: grant.template, scope: draft } })}>{h("bind")}</Button>}
          {canRevoke(timeline, grant) && <Button variant="secondary" data-permit-action="REVOKE" disabled={locked}
            onClick={() => onReview({ purpose, command: { action: "REVOKE", bindingId: grant.bindingId! } })}>{h("revoke")}</Button>}
        </div>
      </>}
    </>}
  </section>;
}

export function HostingPermissions(props: Props) {
  const t = useTranslations("PipelineConsole.hostingPermissions");
  const h = useTranslations("PipelineConsole.hostingObserver");
  const [open, setOpen] = useState(false);
  const [review, setReview] = useState<Review>();
  const release = usePermission("release", props);
  const rollback = usePermission("rollback", props);
  const rows = [release, rollback];
  const saving = rows.some(row => row.state === "saving");
  const locked = saving || props.pending || rows.some(row => row.state === "loading");
  const mismatch = !!(release.grant && rollback.grant && (release.grant.installationId !== rollback.grant.installationId ||
    !sameVersion(release.grant, rollback.grant)));
  const selected = review?.purpose === "release" ? release : rollback;
  const grant = selected.grant;
  const command = review?.command;
  const expires = command?.action === "BIND" ? command.scope.expiresAt : undefined;
  const now = useBoundaryClock(review, undefined, expires ? Date.parse(expires) : undefined);
  const invalid = !!expires && (!validExpiry(expires, now) || props.salesClosed || mismatch);
  const target = props.timeline.enrollment!.target!;
  const question = useRef<HTMLElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const restore = useRef<string | null>(null);
  const current = release.grant ?? rollback.grant;

  useEffect(() => {
    if (review) {
      question.current?.focus({ preventScroll: true });
      body.current?.scrollIntoView?.({ block: "start" });
    } else if (!locked && restore.current) {
      body.current?.querySelector<HTMLButtonElement>(restore.current)?.focus();
      restore.current = null;
    }
  }, [review, locked]);

  function finish(saved: boolean) {
    if (!review) return;
    restore.current = '[data-hosting-purpose="' + review.purpose + '"] [data-permit-action="' + (saved ? "REFRESH" : review.command.action) + '"]';
    setReview(undefined);
  }

  function dismiss() {
    if (saving) return;
    if (review) return finish(false);
    for (const row of rows) row.clear();
    setOpen(false);
  }

  return <div className={styles.delegation + " " + styles.hostingObserver} onKeyDownCapture={event => {
    if (!review || event.key !== "Escape" || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Button data-action="hosting-permissions" size="small" variant="ghost" disabled={props.pending} aria-haspopup="dialog"
      onClick={() => { setOpen(true); void release.load(); void rollback.load(); }}><KeyRound aria-hidden />{t("title")}</Button>
    {open && <Dialog open title={t("title")} closeLabel={h("close")} busy={saving} onClose={dismiss}>
      <div className={styles.delegationBody} ref={body}>
        {!review && <div className={styles.hostingTarget}>
          <strong title={target.deploymentId}>{target.deploymentId}</strong>
          <div title={props.timeline.projectId + " / " + props.timeline.pipelineId}>{props.timeline.projectId} / {props.timeline.pipelineId}</div>
        </div>}
        <p>{t("limits")}</p>
        {review && command && grant ? <section aria-label={t(review.purpose)} data-hosting-purpose={review.purpose} className={styles.delegationScope}>
          <strong ref={question} tabIndex={-1}>{t(command.action === "BIND" ? "confirmBind" : "confirmRevoke", { name: t(review.purpose) })}</strong>
          <Scope grant={grant} scope={command.action === "BIND" ? command.scope : grant.scope} tenant={props.tenant} full />
          {invalid && <p role="alert">{props.salesClosed ? h("closed") : h("expiryError")}</p>}
          <div className={styles.verificationButtons}>
            <Button variant="secondary" onClick={dismiss}>{h("cancel")}</Button>
            <Button data-permit-confirm={command.action} disabled={locked || invalid}
              variant={command.action === "BIND" ? "primary" : "danger"} onClick={() => {
                if (locked || invalid) return;
                void selected.load(command);
                finish(true);
              }}>{command.action === "BIND" ? h("confirmBind") : h("confirmRevoke")}</Button>
          </div>
        </section> : <>
          {mismatch && <div role="status" className={styles.delegationNotice}><TriangleAlert aria-hidden />{t("mismatch")}</div>}
          {current && !mismatch && <div className={styles.poolHeading}>
            <p>{h("current")}</p><strong>{h("version", { generation: current.generation, version: current.resourceVersion })}</strong>
          </div>}
          {rows.map(row => <PermissionRow key={row.purpose} row={row} props={props} locked={locked} mismatch={mismatch} onReview={setReview} />)}
        </>}
      </div>
    </Dialog>}
  </div>;
}
