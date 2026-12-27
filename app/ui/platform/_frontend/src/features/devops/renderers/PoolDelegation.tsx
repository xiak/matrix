"use client";

import { useEffect, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { Activity, CheckCircle2, RefreshCw, Shield, TriangleAlert } from "lucide-react";
import { Badge, Button, Dialog, Spinner } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import {
  allowsPoolAction, registrationClient, type Catalog, type PoolDelegationAction, type PoolDelegationPlan,
  type PoolDelegationReceipt, type PoolHeartbeatAction, type PoolHeartbeatPlan, type PoolObservation
} from "../repositories/registration";
import styles from "./PipelineConsole.module.css";

type Props = { routes: DeliveryRoutes; tenant: string; credential: string; catalog: Catalog; salesClosed: boolean };
type Plan = PoolDelegationPlan | PoolHeartbeatPlan;
type Action = PoolDelegationAction | PoolHeartbeatAction;
type Consent = Exclude<Action, "CHECK">;
type Intent = { action: Action; workloadId: string; reference: string; key: string };
type Ready = { plan: Plan; receipt?: Extract<PoolDelegationReceipt, { status: "ACTIVE" }>; retry?: Action; revoked?: boolean };
type State = Ready | "loading" | "unknown" | "changed" | "denied" | "unavailable" | "checkFailed";

function matches(intent: Intent, plan: Plan) {
  return allowsPoolAction(plan, intent.action) && intent.workloadId === plan.workloadId &&
    (plan.bindingId ?? plan.template.contentDigest) === intent.reference;
}

export function PoolDelegation(props: Props) {
  return <div className={styles.grantActions}>
    <PoolGrantDialog {...props} heartbeat={false} />
    <PoolGrantDialog {...props} heartbeat />
  </div>;
}

// A plan and its receipt are local to this dialog. Only an unresolved operation's
// non-secret request identity survives dismissal, until this pool is left.
function PoolGrantDialog({ routes, tenant, credential, catalog, salesClosed, heartbeat }: Props & { heartbeat: boolean }) {
  const t = useTranslations("PipelineConsole.delegation");
  const label = useTranslations(heartbeat ? "PipelineConsole.poolHeartbeat" : "PipelineConsole.delegation");
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<State>();
  const [confirm, setConfirm] = useState<Consent>();
  const [posting, setPosting] = useState<Action>();
  const request = useRef<AbortController | undefined>(undefined);
  const unresolved = useRef<Intent | undefined>(undefined);
  const cancel = useRef<HTMLButtonElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const primary = useRef<HTMLButtonElement>(null);
  const impact = useRef<HTMLParagraphElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const restoring = useRef<Consent | undefined>(undefined);
  const ready = typeof state === "object" ? state : undefined;
  const plan = ready?.plan;
  const receipt = ready?.receipt;
  const compactScope = !heartbeat && plan?.status === "ACTIVE" && !confirm;
  const pool = catalog.policy.id;
  const closed = (action: Action) => salesClosed && (action === "BIND" || action === "RESUME");

  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (confirm) {
      cancel.current?.focus();
      impact.current?.scrollIntoView?.({ block: "nearest" });
    } else if (restoring.current) {
      (restoring.current === "RESUME" ? primary : review).current?.focus();
      restoring.current = undefined;
    } else if (!posting) {
      if (document.activeElement === document.body) (result.current ? primary : refresh).current?.focus();
      result.current?.scrollIntoView?.({ block: "nearest" });
    }
  }, [confirm, posting, state]);

  function dismiss() {
    if (posting) return;
    if (confirm) {
      setConfirm(undefined);
      restoring.current = confirm;
      return;
    }
    request.current?.abort();
    request.current = undefined;
    setState(undefined);
  }

  async function run(action?: Action) {
    if (request.current || (action && (!plan || closed(action) || !allowsPoolAction(plan, action)))) return;
    const controller = new AbortController();
    const { signal } = controller;
    const client = registrationClient(tenant, credential, signal, routes);
    request.current = controller;
    let applied = false;
    let expectedHeartbeatBinding: string | undefined;
    const uncertain = () => !action || applied ? "unavailable" : action === "CHECK" ? "checkFailed" : "unknown";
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
        if ("state" in plan) {
          if (action === "CHECK") return;
          const grant = await client.updateHeartbeat(catalog, plan, action, key);
          if (grant.status === "ACTIVE") expectedHeartbeatBinding = grant.bindingId;
        } else {
          if (action === "RESUME") return;
          const result = await client.delegate(catalog, plan, action, key);
          if (signal.aborted) return;
          if (result.status === "ACTIVE") {
            unresolved.current = undefined;
            setState({ plan: { ...plan, status: "ACTIVE", bindingId: result.bindingId }, receipt: result });
            return;
          }
        }
        if (signal.aborted) return;
        unresolved.current = undefined;
        applied = true;
        setPosting(undefined);
      }
      setState("loading");
      const saved = await (heartbeat ? client.heartbeat(catalog) : client.delegation(catalog));
      if (signal.aborted) return;
      if (heartbeat && applied && (saved.workloadId !== plan?.workloadId || saved.bindingId !== expectedHeartbeatBinding)) {
        setState("changed");
        return;
      }
      if (unresolved.current && !matches(unresolved.current, saved)) unresolved.current = undefined;
      setState({ plan: saved, retry: unresolved.current?.action, revoked: action === "REVOKE" && saved.status === "UNBOUND" });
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

  const status = typeof state === "string" ? state : plan?.status;
  const actionId = (action: Action | "REFRESH") => heartbeat ? { "data-heartbeat-action": action } : { "data-pool-action": action };
  const Icon = heartbeat ? Activity : Shield;
  return <div className={styles.delegation} onKeyDownCapture={(event) => {
    // Repeated native dialog cancel events can become non-cancelable.
    if (event.key !== "Escape" || (!confirm && !posting) || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Button size="small" variant="ghost" aria-haspopup="dialog" data-action={heartbeat ? "pool-heartbeat" : "pool-delegation"} onClick={() => void run()}>
      <Icon aria-hidden />{label("title")}
    </Button>
    {state && <Dialog open title={label("title")} onClose={dismiss} closeLabel={label("close")} busy={!!posting}
      footer={confirm ? <>
        <Button variant="secondary" ref={cancel} onClick={dismiss}>{t("cancel")}</Button>
        <Button variant={confirm === "REVOKE" ? "danger" : "primary"}
          data-pool-confirm={heartbeat ? undefined : confirm} data-heartbeat-confirm={heartbeat ? confirm : undefined}
          disabled={closed(confirm)} onClick={() => void run(confirm)}>{label(`confirm.${confirm}`)}</Button>
      </> : plan && (plan.status === "ACTIVE" || allowsPoolAction(plan, "BIND")) ? <>
        {allowsPoolAction(plan, "REVOKE") && <Button {...actionId("REVOKE")} variant="secondary" ref={review}
          disabled={!!posting} loading={posting === "REVOKE"} onClick={() => setConfirm("REVOKE")}>{label("REVOKE")}</Button>}
        {allowsPoolAction(plan, "CHECK") && <Button data-pool-action="CHECK" ref={primary} loading={posting === "CHECK"} disabled={!!posting}
          onClick={() => void run("CHECK")}>{t("CHECK")}</Button>}
        {allowsPoolAction(plan, "BIND") && <Button {...actionId("BIND")} ref={review} disabled={!!posting || closed("BIND")} loading={posting === "BIND"}
          onClick={() => setConfirm("BIND")}>{label("BIND")}</Button>}
        {allowsPoolAction(plan, "RESUME") && <Button data-heartbeat-action="RESUME" ref={primary} disabled={!!posting || closed("RESUME")}
          loading={posting === "RESUME"} onClick={() => setConfirm("RESUME")}>{label("RESUME")}</Button>}
      </> : undefined}>
      <div className={styles.delegationBody} data-pool-delegation={heartbeat ? undefined : status} data-pool-heartbeat={heartbeat ? status : undefined}>
        <div className={styles.poolHeading}>
          <div><strong>{pool}</strong><p>{t("source")} · {catalog.capacity.sourceConnectionId}</p></div>
          {state !== "loading" && !confirm && <Button ref={refresh} iconOnly size="large" variant="ghost" title={label("refresh")}
            {...actionId("REFRESH")} aria-label={label("refresh")} disabled={!!posting}
            onClick={() => void run()}><RefreshCw aria-hidden /></Button>}
        </div>
        {typeof state === "string" ? <p role={state === "loading" ? "status" : "alert"} className={styles.delegationNotice}>
          {state === "loading" ? <Spinner /> : <TriangleAlert aria-hidden />}{label(state)}
        </p> : <>
          <div className={styles.delegationScope}>
            <div className={styles.poolHeading}>
              <strong>{label("scope")}</strong>
              <Badge status={state.plan.status === "ACTIVE" ? "info" : "neutral"}>{t(state.plan.status)}</Badge>
            </div>
            {!compactScope && <p>{label("hint", { seconds: state.plan.sessionSeconds })}</p>}
            <p>{label("limits")}</p>
          </div>
          {confirm ? <p role="alert" ref={impact} className={styles.delegationNotice}>
            <TriangleAlert aria-hidden />{label(`impact.${confirm}`, { name: pool })}
          </p> : <>
            {"state" in state.plan && !posting && <HeartbeatState plan={state.plan} />}
            {state.revoked && <p role="status">{label("revoked")}</p>}
            {state.retry && !closed(state.retry) && <p role="status">{t("retry", { action: label(state.retry) })}</p>}
            {salesClosed && (allowsPoolAction(state.plan, "BIND") || allowsPoolAction(state.plan, "RESUME")) &&
              <p role="status">{label("closed")}</p>}
            {receipt && !posting && <div ref={result} role="status" data-verification={receipt.verification}>
              <div className={styles.delegationNotice}>
                {receipt.verification === "VERIFIED" ? <CheckCircle2 aria-hidden /> : <TriangleAlert aria-hidden />}
                {t(`verification.${receipt.verification}`)}
              </div>
              {receipt.verification === "VERIFIED" && <PoolReadout snapshot={receipt.observation} />}
            </div>}
          </>}
          <details key={confirm ?? "status"} className={styles.delegationDetails}>
            <summary>{label("details")}</summary>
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

function HeartbeatState({ plan }: { plan: PoolHeartbeatPlan }) {
  const t = useTranslations("PipelineConsole.poolHeartbeat");
  return <div role="status" className={styles.heartbeat} data-heartbeat-state={plan.state}>
    <div className={styles.poolHeading}>
      <strong>{t("state")}</strong>
      <Badge status={plan.state === "BLOCKED" || plan.state === "STALE" ? "warning" : plan.state === "CURRENT" ? "success" : "neutral"}>
        {t(`states.${plan.state}`)}
      </Badge>
    </div>
    {plan.observedAt && <p className={styles.observedAt}>{t("observedAt")} <ObservationTime value={plan.observedAt} /></p>}
    <p>{t(`explain.${plan.state}`)}</p>
  </div>;
}

function ObservationTime({ value }: { value: string }) {
  const locale = useLocale();
  return <time dateTime={value} title={value}>
    {new Date(value).toLocaleString(locale, {
      timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZoneName: "short"
    })}
  </time>;
}

function PoolReadout({ snapshot }: { snapshot: PoolObservation }) {
  const t = useTranslations("PipelineConsole.delegation");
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
        <p className={styles.observedAt}>{t("observedAt")} <ObservationTime value={nodes.observedAt} /></p>
        <p>{t("nodeLimits")}</p>
      </> : <p>{t("retryNodes")}</p>}
    </div>}
  </>;
}
