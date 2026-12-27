"use client";

import { useEffect, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { CheckCircle2, RefreshCw, Shield, TriangleAlert } from "lucide-react";
import { Badge, Button, Dialog, Spinner } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import {
  registrationClient, type Catalog, type PoolDelegationAction, type PoolDelegationPlan, type PoolDelegationReceipt, type PoolObservation
} from "../repositories/registration";
import styles from "./PipelineConsole.module.css";

type Props = { routes: DeliveryRoutes; tenant: string; credential: string; catalog: Catalog; salesClosed: boolean };
type Intent = { action: PoolDelegationAction; workloadId: string; reference: string; key: string };
type Ready = { plan: PoolDelegationPlan; receipt?: Extract<PoolDelegationReceipt, { status: "ACTIVE" }>; retry?: PoolDelegationAction; revoked?: boolean };
type State = Ready | "loading" | "unknown" | "changed" | "denied" | "unavailable" | "checkFailed";

function matches(intent: Intent, plan: PoolDelegationPlan) {
  return intent.workloadId === plan.workloadId && (intent.action === "BIND"
    ? plan.status === "UNBOUND" && plan.template.contentDigest === intent.reference
    : plan.status === "ACTIVE" && plan.bindingId === intent.reference);
}

// A plan and its receipt are local to this dialog. Only an unresolved operation's
// non-secret request identity survives dismissal, until this pool is left.
export function PoolDelegation({ routes, tenant, credential, catalog, salesClosed }: Props) {
  const t = useTranslations("PipelineConsole.delegation");
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<State>();
  const [confirm, setConfirm] = useState<"BIND" | "REVOKE">();
  const [posting, setPosting] = useState<PoolDelegationAction>();
  const request = useRef<AbortController | undefined>(undefined);
  const unresolved = useRef<Intent | undefined>(undefined);
  const cancel = useRef<HTMLButtonElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const check = useRef<HTMLButtonElement>(null);
  const impact = useRef<HTMLParagraphElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const restoring = useRef(false);
  const ready = typeof state === "object" ? state : undefined;
  const plan = ready?.plan;
  const receipt = ready?.receipt;
  const compactScope = plan?.status === "ACTIVE" && !confirm;
  const pool = catalog.policy.id;

  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (confirm) {
      cancel.current?.focus();
      impact.current?.scrollIntoView?.({ block: "nearest" });
    } else if (restoring.current) {
      restoring.current = false;
      review.current?.focus();
    } else if (!posting) {
      if (document.activeElement === document.body) (result.current ? check : refresh).current?.focus();
      result.current?.scrollIntoView?.({ block: "nearest" });
    }
  }, [confirm, posting, state]);

  function dismiss() {
    if (posting) return;
    if (confirm) {
      setConfirm(undefined);
      restoring.current = true;
      return;
    }
    request.current?.abort();
    request.current = undefined;
    setState(undefined);
  }

  async function run(action?: PoolDelegationAction) {
    if (request.current || (action && !plan) || (action === "BIND" && salesClosed)) return;
    const controller = new AbortController();
    const { signal } = controller;
    const client = registrationClient(tenant, credential, signal, routes);
    request.current = controller;
    let revoked = false;
    const uncertain = () => !action || revoked ? "unavailable" : action === "CHECK" ? "checkFailed" : "unknown";
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setState(uncertain());
      setPosting(undefined);
    }, 20000);
    signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    setConfirm(undefined);
    setPosting(action);
    try {
      if (action && plan) {
        const previous = unresolved.current;
        const key = previous?.action === action && matches(previous, plan) ? previous.key : requestToken("delegate-");
        unresolved.current = { key, action, workloadId: plan.workloadId, reference: plan.bindingId ?? plan.template.contentDigest };
        const result = await client.delegate(catalog, plan, action, key);
        if (signal.aborted) return;
        unresolved.current = undefined;
        if (result.status === "ACTIVE") {
          setState({ plan: { ...plan, status: "ACTIVE", bindingId: result.bindingId }, receipt: result });
          return;
        }
        revoked = true;
        setPosting(undefined);
      }
      setState("loading");
      const saved = await client.delegation(catalog);
      if (signal.aborted) return;
      if (unresolved.current && !matches(unresolved.current, saved)) unresolved.current = undefined;
      setState({ plan: saved, retry: unresolved.current?.action, revoked: revoked && saved.status === "UNBOUND" });
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) {
        unresolved.current = undefined;
        setState("denied");
        if (status === 401) expire(credential);
      } else if (status === 409 || status === 400 || status === 422) {
        unresolved.current = undefined;
        setState("changed");
      } else setState(uncertain());
    } finally {
      clearTimeout(timeout);
      if (request.current === controller) {
        request.current = undefined;
        setPosting(undefined);
      }
    }
  }

  return <div className={styles.delegation}>
    <Button size="small" variant="ghost" aria-haspopup="dialog" data-action="pool-delegation" onClick={() => void run()}>
      <Shield aria-hidden />{t("title")}
    </Button>
    {state && <Dialog open title={t("title")} onClose={dismiss} closeLabel={t("close")} busy={!!posting}
      footer={confirm ? <>
        <Button variant="secondary" ref={cancel} onClick={dismiss}>{t("cancel")}</Button>
        <Button variant={confirm === "REVOKE" ? "danger" : "primary"} data-pool-confirm={confirm}
          disabled={confirm === "BIND" && salesClosed} onClick={() => void run(confirm)}>{t(`confirm.${confirm}`)}</Button>
      </> : plan ? <>
        {plan.status === "ACTIVE" && <Button data-pool-action="REVOKE" variant="secondary" ref={review}
          disabled={!!posting} loading={posting === "REVOKE"} onClick={() => setConfirm("REVOKE")}>{t("REVOKE")}</Button>}
        {plan.status === "ACTIVE" ? <Button data-pool-action="CHECK" ref={check} loading={posting === "CHECK"} disabled={!!posting}
          onClick={() => void run("CHECK")}>{t("CHECK")}</Button>
          : <Button data-pool-action="BIND" ref={review} disabled={!!posting || salesClosed} loading={posting === "BIND"}
            onClick={() => setConfirm("BIND")}>{t("BIND")}</Button>}
      </> : undefined}>
      <div className={styles.delegationBody} data-pool-delegation={typeof state === "string" ? state : state.plan.status}>
        <div className={styles.poolHeading}>
          <div><strong>{pool}</strong><p>{t("source")} · {catalog.capacity.sourceConnectionId}</p></div>
          {state !== "loading" && !confirm && <Button ref={refresh} iconOnly size="large" variant="ghost" title={t("refresh")}
            data-pool-action="REFRESH" aria-label={t("refresh")} disabled={!!posting}
            onClick={() => void run()}><RefreshCw aria-hidden /></Button>}
        </div>
        {typeof state === "string" ? <p role={state === "loading" ? "status" : "alert"} className={styles.delegationNotice}>
          {state === "loading" ? <Spinner /> : <TriangleAlert aria-hidden />}{t(state)}
        </p> : <>
          <div className={styles.delegationScope}>
            <div className={styles.poolHeading}>
              <strong>{t("scope")}</strong>
              <Badge status={state.plan.status === "ACTIVE" ? "info" : "neutral"}>{t(state.plan.status)}</Badge>
            </div>
            {!compactScope && <p>{t("hint", { seconds: state.plan.sessionSeconds })}</p>}
            <p>{t("limits")}</p>
          </div>
          {confirm ? <p role="alert" ref={impact} className={styles.delegationNotice}>
            <TriangleAlert aria-hidden />{t(`impact.${confirm}`, { name: pool })}
          </p> : <>
            {state.revoked && <p role="status">{t("revoked")}</p>}
            {state.retry && <p role="status">{t("retry", { action: t(state.retry) })}</p>}
            {salesClosed && state.plan.status === "UNBOUND" && <p role="status">{t("closed")}</p>}
            {receipt && !posting && <div ref={result} role="status" data-verification={receipt.verification}>
              <div className={styles.delegationNotice}>
                {receipt.verification === "VERIFIED" ? <CheckCircle2 aria-hidden /> : <TriangleAlert aria-hidden />}
                {t(`verification.${receipt.verification}`)}
              </div>
              {receipt.verification === "VERIFIED" && <PoolReadout snapshot={receipt.observation} />}
            </div>}
          </>}
          <details key={confirm ?? "status"} className={styles.delegationDetails}>
            <summary>{t("details")}</summary>
            {compactScope && <p>{t("hint", { seconds: state.plan.sessionSeconds })}</p>}
            <dl>
              <div><dt>{t("permission")}</dt><dd><code>{state.plan.permission}</code></dd></div>
              <div><dt>{t("template")}</dt><dd><code>{state.plan.template.id} · v{state.plan.template.version}</code></dd></div>
              <div><dt>{t("digest")}</dt><dd><code>{state.plan.template.contentDigest}</code></dd></div>
              <div><dt>{t("workload")}</dt><dd><code>{state.plan.workloadId}</code></dd></div>
              {state.plan.bindingId && <div><dt>{t("binding")}</dt><dd><code>{state.plan.bindingId}</code></dd></div>}
            </dl>
          </details>
        </>}
      </div>
    </Dialog>}
  </div>;
}

function PoolReadout({ snapshot }: { snapshot: PoolObservation }) {
  const t = useTranslations("PipelineConsole.delegation");
  const locale = useLocale();
  const { online, paused, parallelism, version, nodes } = snapshot;
  return <>
    <dl className={styles.observation}>
      <div><dt>{t("capacity")}</dt><dd data-capacity={online ? "ONLINE" : "OFFLINE"}>{t(online ? "online" : "offline")}</dd></div>
      <div><dt>{t("schedule")}</dt><dd>{t(paused ? "paused" : "running")}</dd></div>
      <div><dt>{t("parallelism")}</dt><dd>{parallelism}</dd></div>
      <div><dt>{t("version")}</dt><dd>v{version}</dd></div>
    </dl>
    <p className={styles.capacityWindow}>{t(online ? "capacityRecent" : "capacityStale")}</p>
    {nodes && <div className={styles.nodeReadout} data-node-observation={nodes.status}>
      <div className={styles.nodeHeading}>
        <strong>{t("selectedNodes")}</strong>
        {nodes.status === "VERIFIED"
          ? <span data-node-count>{t("connected", { count: nodes.connected, selected: nodes.selected })}</span>
          : <span>{t("nodesUnavailable")}</span>}
      </div>
      {nodes.status === "VERIFIED" ? <>
        <p className={styles.observedAt}>{t("observedAt")} <time dateTime={nodes.observedAt} title={nodes.observedAt}>
          {new Date(nodes.observedAt).toLocaleString(locale, {
            timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit",
            hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZoneName: "short"
          })}
        </time></p>
        <p>{t("nodeLimits")}</p>
      </> : <p>{t("retryNodes")}</p>}
    </div>}
  </>;
}
