"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { Activity, Cable, CheckCircle2, GitPullRequest, Hammer, Link2, PackageCheck, RefreshCw, Shield, TriangleAlert } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes, Timeline } from "../repositories/delivery";
import { hostingObserver, type HostingGrant } from "../repositories/hostingObserver";
import { hostingPermission, matchesPermit, samePath, sameScope, type Permit, type Purpose } from "../repositories/hostingPermissions";
import { UTC } from "./HostingExpiry";
import { useBoundaryClock } from "./useBoundaryClock";
import { useProjectRead } from "./useProjectRead";
import {
  allowsGrantAction, isRoutePermit, registrationClient, type Catalog, type GrantAction as Action, type GrantPlan as Plan,
  type DeliveryGrantPlan, type DeliveryGrantReceipt, type DeliveryHeartbeatPlan, type DeliveryObservation, type DeliveryPurpose,
  type PoolDelegationReceipt, type PoolHeartbeatPlan, type PoolObservation, type PoolPurpose, type VerificationPurpose
} from "../repositories/registration";
import styles from "./PipelineConsole.module.css";

type Access = { routes: DeliveryRoutes; tenant: string; credential: string; salesClosed: boolean };
type Props = Access & { catalog: Catalog };
type DeliveryProps = Access & { timeline: Timeline; pending: boolean };
type Consent = Exclude<Action, "CHECK">;
type Intent = { action: Action; workloadId: string; reference: string; key: string; targetBindingId?: string; targetScope?: string };
type Ready = { plan: Plan; receipt?: Extract<PoolDelegationReceipt | DeliveryGrantReceipt, { status: "ACTIVE" }>;
  retry?: Action; retryTarget?: string; revoked?: boolean };
type State = Ready | "loading" | "unknown" | "changed" | "denied" | "unavailable" | "checkFailed";

function matches(intent: Intent, plan: Plan) {
  return allowsGrantAction(plan, intent.action) && intent.workloadId === plan.workloadId &&
    (plan.bindingId ?? plan.template.contentDigest) === intent.reference;
}

export function PoolDelegation(props: Props) {
  return <div className={styles.grantActions}>
    <GrantDialog {...props} heartbeat={false} />
    <GrantDialog {...props} heartbeat />
    <PairedGrants {...props} />
  </div>;
}

export function DeliveryDelegation(props: DeliveryProps) {
  const { executor, enrollment, revisionDigest, pipelineId } = props.timeline;
  if (!executor || !enrollment) return null;
  const identity = [pipelineId, revisionDigest, executor.id, executor.version, executor.command.profileDigest, enrollment];
  return <div key={JSON.stringify(identity)} className={styles.deliveryActions}>
    <GrantDialog {...props} heartbeat={false} />
    <GrantDialog {...props} heartbeat />
    <PairedGrants {...props} kind="build" />
    <PairedGrants {...props} kind="publication" />
  </div>;
}

// Each grant owns its request, observation and retry key. No grant state
// survives a change of tenant, credential, pool or delivery assignment.
function useGrant(props: (Props & { purpose: PoolPurpose }) | (DeliveryProps & { purpose: DeliveryPurpose })) {
  const { routes, tenant, credential, salesClosed } = props;
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<State>();
  const [confirm, setConfirm] = useState<Consent>();
  const [posting, setPosting] = useState<Action>();
  const request = useRef<AbortController | undefined>(undefined);
  const unresolved = useRef<Intent | undefined>(undefined);
  const routeIdentity = useRef<string | undefined>(undefined);
  const plan = typeof state === "object" ? state.plan : undefined;
  const closed = (action: Action) => salesClosed && (action === "BIND" || action === "RESUME");

  useEffect(() => () => request.current?.abort(), []);

  function clear() {
    request.current?.abort();
    request.current = undefined;
    setConfirm(undefined);
    routeIdentity.current = undefined;
    setState(undefined);
  }

  async function run(action?: Action, target?: HostingGrant | Permit) {
    if (request.current || ("timeline" in props && props.pending) || (action && (!plan || closed(action) || !allowsGrantAction(plan, action)))) return;
    const controller = new AbortController();
    const { signal } = controller;
    const client = registrationClient(tenant, credential, signal, routes);
    request.current = controller;
    let applied = false;
    let expectedBinding: string | undefined;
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
        const targetBindingId = action === "BIND" ? target?.bindingId : undefined;
        const targetScope = action === "BIND" && target && "purpose" in target && target.scope
          ? JSON.stringify(target.scope, Object.keys(target.scope).sort()) : undefined;
        const key = previous?.action === action && matches(previous, plan) && previous.targetBindingId === targetBindingId &&
          previous.targetScope === targetScope
          ? previous.key : requestToken("delegate-");
        unresolved.current = { key, action, workloadId: plan.workloadId, reference: plan.bindingId ?? plan.template.contentDigest, targetBindingId, targetScope };
        const grant = "timeline" in props && "pipelineId" in plan
          ? await client.updateDeliveryGrant(props.timeline, props.purpose, plan, action, key, target)
          : "catalog" in props && "poolId" in plan ? await client.updateGrant(props.catalog, props.purpose, plan, action, key) : undefined;
        if (!grant) throw new HttpProblem(409, "SETUP_CHANGED");
        if (signal.aborted) return;
        unresolved.current = undefined;
        if (grant.status === "ACTIVE") {
          if ((plan.permission === "devops.executor-pool.discover" || plan.permission === "devops.delivery-route.discover") && grant.verification) {
            setState({ plan: { ...plan, status: "ACTIVE", bindingId: grant.bindingId }, receipt: grant });
            return;
          }
          expectedBinding = grant.bindingId;
        }
        applied = true;
        setPosting(undefined);
      }
      setState("loading");
      const saved = "timeline" in props ? await client.deliveryGrant(props.timeline, props.purpose)
        : await client.poolGrant(props.catalog, props.purpose);
      if (signal.aborted) return;
      if ("pipelineId" in saved) {
        const identity = JSON.stringify([saved.workloadId, saved.repositoryBindingId, saved.sourceConnectionId]);
        if (routeIdentity.current && identity !== routeIdentity.current) throw new HttpProblem(409, "SETUP_CHANGED");
        routeIdentity.current = identity;
      }
      if (applied && (saved.workloadId !== plan?.workloadId || saved.bindingId !== expectedBinding ||
          (isRoutePermit(saved) && saved.status === "ACTIVE" && (!target || !("purpose" in target) || !target.scope ||
            saved.targetBindingId !== target.bindingId || !sameScope(saved.targetScope, target.scope))) ||
          (saved.permission === "devops.delivery-route.hosting.observe" && saved.status === "ACTIVE" &&
            saved.targetBindingId !== target?.bindingId))) {
        setState("changed");
        return;
      }
      if (unresolved.current && !matches(unresolved.current, saved)) unresolved.current = undefined;
      setState({ plan: saved, retry: unresolved.current?.action, retryTarget: unresolved.current?.targetBindingId,
        revoked: action === "REVOKE" && saved.status === "UNBOUND" });
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) {
        unresolved.current = undefined;
        routeIdentity.current = undefined;
        setState("denied");
        if (status === 401) expire(credential);
      } else if (error instanceof HttpProblem && error.code === "HOSTING_REVIEW_UNAVAILABLE") {
        unresolved.current = undefined;
        setState("unavailable");
      } else if (status === 409 || status === 400 || status === 422 || (status === 404 && "timeline" in props)) {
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

  return { state, plan, posting, confirm, setConfirm, clear, closed, run };
}

function GrantDialog(props: (Props | DeliveryProps) & { heartbeat: boolean }) {
  const grant = useGrant({ ...props, purpose: props.heartbeat ? "heartbeat" : "observer" });
  return <GrantPanel {...props} grant={grant} />;
}

type TargetReview = { data?: HostingGrant; status: HostingGrant["status"] | "foreign" | "changed" | "unavailable" | "denied" | "loading" };

// The two authorities are independent. A late or denied hosting read never gates DevOps revocation.
export function RouteHosting(props: DeliveryProps) {
  const { credential, routes, salesClosed } = props;
  const expire = useExpireEffectiveCredential();
  const grant = useGrant({ ...props, purpose: "hosting-observer" });
  const plan = grant.plan?.permission === "devops.delivery-route.hosting.observe" ? grant.plan : undefined;
  const read = useMemo(() => async (signal: AbortSignal) => !plan || plan.status === "INCOMPLETE" ? null :
    hostingObserver(routes, credential, plan.projectId, plan.target.deploymentId, salesClosed, signal),
    [routes, credential, plan, salesClosed]);
  const response = useProjectRead(read, () => expire(credential));
  const data = response?.data ?? undefined;
  const now = useBoundaryClock(data, data?.expiresAt ? Date.parse(data.expiresAt) : undefined);
  function review(): TargetReview {
    if (!response) return { status: "loading" };
    if (!data) return { status: response.error === "denied" || response.error === "changed" ? response.error : "unavailable" };
    if (data.projectId && data.projectId !== plan?.projectId) return { status: "foreign" };
    if (data.status === "ACTIVE") {
      if (data.expiresAt && Date.parse(data.expiresAt) <= now) return { data, status: "EXPIRED" };
      if (plan?.status === "ACTIVE" && plan.targetBindingId !== data.bindingId) return { data, status: "changed" };
    }
    return { data, status: data.status };
  }
  return <GrantPanel {...props} grant={grant} heartbeat={false} pairing={review()} />;
}

function GrantPanel(props: (Props | DeliveryProps) & {
  heartbeat: boolean; grant: ReturnType<typeof useGrant>; pairing?: TargetReview;
}) {
  const { salesClosed, heartbeat } = props;
  const delivery = "timeline" in props;
  const route = useTranslations("PipelineConsole.deliveryDelegation");
  const renewal = useTranslations("PipelineConsole.deliveryHeartbeat");
  const paired = useTranslations("PipelineConsole.routeHosting");
  const { pairing } = props;
  const { state, plan, posting, confirm, setConfirm, clear, closed, run } = props.grant;
  const blocked = (action: Action) => closed(action) || (action === "BIND" && !!pairing && pairing.status !== "ACTIVE");
  const t = useTranslations("PipelineConsole.delegation");
  const label = useTranslations(heartbeat ? "PipelineConsole.poolHeartbeat" : "PipelineConsole.delegation");
  const cancel = useRef<HTMLButtonElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const primary = useRef<HTMLButtonElement>(null);
  const impact = useRef<HTMLParagraphElement>(null);
  const result = useRef<HTMLDivElement>(null);
  const restoring = useRef<Consent | undefined>(undefined);
  const receipt = typeof state === "object" ? state.receipt : undefined;
  const compactScope = !heartbeat && plan?.status === "ACTIVE" && !confirm && (!delivery || !!receipt);
  const name = delivery ? props.timeline.pipelineId : props.catalog.policy.id;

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
    clear();
  }

  const status = typeof state === "string" ? state : plan?.status;
  const entry = pairing ? "route-hosting" : delivery ? (heartbeat ? "delivery-heartbeat" : "delivery-delegation")
    : heartbeat ? "pool-heartbeat" : "pool-delegation";
  const prefix = pairing ? entry : delivery ? (heartbeat ? "delivery-heartbeat" : "delivery") : heartbeat ? "heartbeat" : "pool";
  const actionId = (action: Action | "REFRESH") => ({ ["data-" + prefix + "-action"]: action });
  const scope = pairing ? paired : delivery ? (heartbeat ? renewal : route) : label;
  const title = scope("title");
  const question = confirm && (delivery && !heartbeat
    ? (pairing ? paired : route)(confirm === "REVOKE" ? "revoke" : "bind", { name })
    : (delivery ? renewal : label)(`impact.${confirm}`, { name }));
  const Icon = pairing ? Cable : heartbeat ? Activity : Shield;
  return <div className={styles.delegation} onKeyDownCapture={(event) => {
    // Repeated native dialog cancel events can become non-cancelable.
    if (event.key !== "Escape" || (!confirm && !posting) || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Button size="small" variant="ghost" aria-haspopup="dialog" disabled={delivery && props.pending}
      data-action={entry} aria-label={title} onClick={() => void run()}>
      <Icon aria-hidden />{delivery && !pairing
        ? <><span className={styles.full}>{title}</span><span className={styles.compact}>{heartbeat ? renewal("short") : route("short")}</span></>
        : title}
    </Button>
    {state && <Dialog open title={title} onClose={dismiss} closeLabel={scope("close")} busy={!!posting}
      footer={confirm ? <>
        <Button variant="secondary" ref={cancel} onClick={dismiss}>{t("cancel")}</Button>
        <Button variant={confirm === "REVOKE" ? "danger" : "primary"}
          {...{ ["data-" + prefix + "-confirm"]: confirm }}
          disabled={blocked(confirm)} onClick={() => void run(confirm, confirm === "BIND" ? pairing?.data : undefined)}>{label(`confirm.${confirm}`)}</Button>
      </> : plan && (allowsGrantAction(plan, "REVOKE") || allowsGrantAction(plan, "BIND")) ? <>
        {allowsGrantAction(plan, "REVOKE") && <Button {...actionId("REVOKE")} variant="secondary" ref={review}
          disabled={!!posting} loading={posting === "REVOKE"} onClick={() => setConfirm("REVOKE")}>{label("REVOKE")}</Button>}
        {allowsGrantAction(plan, "CHECK") && <Button {...actionId("CHECK")} ref={primary} loading={posting === "CHECK"} disabled={!!posting}
          onClick={() => void run("CHECK")}>{t("CHECK")}</Button>}
        {allowsGrantAction(plan, "BIND") && <Button {...actionId("BIND")} ref={review} disabled={!!posting || blocked("BIND")} loading={posting === "BIND"}
          onClick={() => setConfirm("BIND")}>{label("BIND")}</Button>}
        {allowsGrantAction(plan, "RESUME") && <Button {...actionId("RESUME")} ref={primary} disabled={!!posting || closed("RESUME")}
          loading={posting === "RESUME"} onClick={() => setConfirm("RESUME")}>{label("RESUME")}</Button>}
      </> : undefined}>
      <div className={styles.delegationBody} {...{ ["data-" + entry]: status }}>
        <div className={styles.poolHeading}>
          <div><strong>{name}</strong>
            <p>{delivery ? route("assignment", { name: props.timeline.projectId, version: props.timeline.executor!.version })
              : t("source") + " · " + props.catalog.capacity.sourceConnectionId}</p>
          </div>
          {state !== "loading" && !confirm && <Button ref={refresh} iconOnly size="large" variant="ghost" title={label("refresh")}
            {...actionId("REFRESH")} aria-label={label("refresh")} disabled={!!posting}
            onClick={() => void run()}><RefreshCw aria-hidden /></Button>}
        </div>
        {typeof state === "string" ? <p role={state === "loading" ? "status" : "alert"} className={styles.delegationNotice}>
          {state === "loading" ? <Spinner /> : <TriangleAlert aria-hidden />}{state === "changed" ? scope("changed") : label(state)}
        </p> : <>
          {state.plan.permission === "devops.delivery-route.heartbeat" && !confirm && !posting && <HeartbeatState plan={state.plan} />}
          <div className={styles.delegationScope}>
            <div className={styles.poolHeading}>
              <strong>{scope("scope")}</strong>
              <Badge status={state.plan.status === "ACTIVE" ? "info" : "neutral"}>{t(state.plan.status)}</Badge>
            </div>
            {!compactScope && <p>{scope("hint", { seconds: state.plan.sessionSeconds })}</p>}
            <p>{scope("limits")}</p>
            {state.plan.status === "INCOMPLETE" && <p role="status">{paired("incomplete")}</p>}
            {"pipelineId" in state.plan && !pairing && (heartbeat
              ? <p>{renewal("executor", { name: state.plan.executorId })}</p>
              : <DeliveryScope plan={state.plan} />)}
          </div>
          {pairing && state.plan.permission === "devops.delivery-route.hosting.observe" && state.plan.status !== "INCOMPLETE" &&
            <HostingPair plan={state.plan} review={pairing} confirming={confirm === "BIND"} />}
          {confirm ? <p role="alert" ref={impact} className={styles.delegationNotice}>
            <TriangleAlert aria-hidden />{question}
          </p> : <>
            {state.plan.permission === "devops.executor-pool.heartbeat" && !posting && <HeartbeatState plan={state.plan} />}
            {state.revoked && <p role="status">{scope("revoked")}</p>}
            {state.retry && !blocked(state.retry) && (!state.retryTarget || state.retryTarget === pairing?.data?.bindingId) &&
              <p role="status">{t("retry", { action: label(state.retry) })}</p>}
            {salesClosed && (allowsGrantAction(state.plan, "BIND") || allowsGrantAction(state.plan, "RESUME")) &&
              <p role="status">{label("closed")}</p>}
            {receipt && !posting && <div ref={result} role="status" data-verification={delivery ? undefined : receipt.verification}
              data-delivery-verification={delivery ? receipt.verification : undefined}>
              <div className={styles.delegationNotice}>
                {receipt.verification === "VERIFIED" ? <CheckCircle2 aria-hidden /> : <TriangleAlert aria-hidden />}
                {t(`verification.${receipt.verification}`)}
              </div>
              {receipt.verification === "VERIFIED" && ("assignmentVersion" in receipt.observation
                ? <DeliveryReadout snapshot={receipt.observation} /> : <PoolReadout snapshot={receipt.observation} />)}
            </div>}
          </>}
          <GrantDetails key={confirm ?? "status"} title={label("details")} plan={state.plan} compact={compactScope} />
        </>}
      </div>
    </Dialog>}
  </div>;
}

const pairLabels = {
  pool: "PipelineConsole.poolVerification",
  build: "PipelineConsole.deliveryBuild",
  publication: "PipelineConsole.deliveryPublication"
} as const;

export function PairedGrants(props: Props | (DeliveryProps & { kind: "build" | "publication" | "hosting" })) {
  const delivery = "timeline" in props;
  const prefix = delivery ? props.kind : "pool";
  const publication = prefix === "publication";
  const hosting = prefix === "hosting";
  const Icon = hosting ? Link2 : publication ? PackageCheck : delivery ? Hammer : GitPullRequest;
  const t = useTranslations(hosting ? "PipelineConsole.routePermits" : pairLabels[prefix]);
  const route = useTranslations("PipelineConsole.deliveryDelegation");
  const common = useTranslations("PipelineConsole.delegation");
  const first = useGrant(delivery
    ? { ...props, purpose: hosting ? "hosting-release" : publication ? "publication-read" : "build-claim" }
    : { ...props, purpose: "claim" });
  const second = useGrant(delivery
    ? { ...props, purpose: hosting ? "hosting-rollback" : publication ? "publication-write" : "build-receipt" }
    : { ...props, purpose: "receipt" });
  const pending = first.confirm ? first : second.confirm ? second : undefined;
  const busy = !!(first.posting || second.posting);
  const mismatch = first.plan && second.plan && (first.plan.workloadId !== second.plan.workloadId ||
    ("pipelineId" in first.plan && "pipelineId" in second.plan &&
      (first.plan.sourceConnectionId !== second.plan.sourceConnectionId ||
       first.plan.repositoryBindingId !== second.plan.repositoryBindingId)) ||
    (first.plan.bindingId && first.plan.bindingId === second.plan.bindingId));

  function queryBoth() {
    void first.run();
    void second.run();
  }
  function dismiss() {
    if (busy) return;
    if (pending) {
      pending.setConfirm(undefined);
      return;
    }
    first.clear();
    second.clear();
  }

  return <div className={styles.delegation} onKeyDownCapture={(event) => {
    if (event.key !== "Escape" || (!pending && !busy) || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Button size="small" variant="ghost" aria-haspopup="dialog" disabled={delivery && props.pending}
      data-action={hosting ? "route-permits" : delivery ? "delivery-" + prefix : "pool-verification"} aria-label={t("title")} onClick={queryBoth}>
      <Icon aria-hidden />{delivery && !hosting
        ? <><span className={styles.full}>{t("title")}</span><span className={styles.compact}>{t("short")}</span></>
        : t("title")}
    </Button>
    {(first.state || second.state) && <Dialog open title={t("title")} closeLabel={t("close")} busy={busy} onClose={dismiss}>
      <div className={styles.delegationBody}>
        {!(hosting && pending) && <div className={styles.poolHeading}>
          {delivery ? <div><strong>{props.timeline.pipelineId}</strong>
            <p>{route("assignment", { name: props.timeline.projectId, version: props.timeline.executor!.version })}</p>
            {publication && <p>Zot · {props.timeline.enrollment!.destination.repository}</p>}
            {hosting && <p>{props.timeline.enrollment!.target!.deploymentId} / {props.timeline.enrollment!.target!.component}</p>}
          </div> : <div><strong>{props.catalog.policy.id}</strong><p>{common("source")} · {props.catalog.capacity.sourceConnectionId}</p></div>}
        </div>}
        {!(hosting && pending) && <p>{t("scope", { seconds: 60 })}</p>}
        {mismatch ? <>
          <p role="alert" className={styles.delegationNotice}><TriangleAlert aria-hidden />{t("mismatch")}</p>
          <Button variant="secondary" {...{ ["data-" + (hosting ? "pair" : prefix) + "-action"]: "REFRESH" }} onClick={queryBoth}>{common("refresh")}</Button>
        </> : hosting ? delivery && <>
          <RoutePermitRow props={props} purpose="release" grant={first} hidden={!!second.confirm} locked={busy || second.state === "loading"} />
          <RoutePermitRow props={props} purpose="rollback" grant={second} hidden={!!first.confirm} locked={busy || first.state === "loading"} />
        </> : <>
          <GrantRow prefix={prefix} purpose={publication ? "read" : "claim"} grant={first}
            locked={busy || !!second.confirm || (delivery && second.state === "loading")} />
          <GrantRow prefix={prefix} purpose={publication ? "write" : "receipt"} grant={second}
            readOnly={publication && first.plan?.status === "ACTIVE" && second.plan?.status === "UNBOUND"}
            locked={busy || !!first.confirm || (delivery && first.state === "loading")} />
        </>}
        {props.salesClosed && <p role="status">{common("closed")}</p>}
      </div>
    </Dialog>}
  </div>;
}

function GrantRow({ prefix, purpose, grant, locked, readOnly }: {
  prefix: keyof typeof pairLabels; purpose: VerificationPurpose | "read" | "write";
  grant: ReturnType<typeof useGrant>; locked: boolean; readOnly?: boolean;
}) {
  const labels = useTranslations(pairLabels[prefix]);
  const t = useTranslations("PipelineConsole.verificationActions");
  const common = useTranslations("PipelineConsole.delegation");
  const { state, plan, posting, confirm, setConfirm, closed, run } = grant;
  const title = labels(`${purpose}.title`);
  const titleId = useId();
  const data = (key: string, value: string) => ({ [`data-${prefix}-${key}`]: value });
  const action = plan?.status === "ACTIVE" ? "REVOKE" : "BIND";
  const cancel = useRef<HTMLButtonElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const restore = useRef<"trigger" | "refresh" | null>(null);
  useEffect(() => {
    if (confirm) {
      restore.current = "trigger";
      cancel.current?.focus();
    } else if (restore.current && !posting && state !== "loading") {
      if (restore.current === "trigger") trigger.current?.focus();
      else if (document.activeElement === document.body) refresh.current?.focus();
      restore.current = null;
    }
  }, [confirm, posting, state]);

  return <section aria-labelledby={titleId} {...data("purpose", purpose)} className={styles.delegationScope}>
    <div className={styles.poolHeading}>
      <div className={styles.verificationHeading}>
        <strong id={titleId}>{title}</strong>
        {plan && <Badge role="status" {...data("status", plan.status)} status={plan.status === "ACTIVE" ? "info" : "neutral"}>{common(plan.status)}</Badge>}
      </div>
      <Button ref={refresh} {...data("action", "REFRESH")} variant="ghost" size="large" iconOnly disabled={locked || !!confirm || state === "loading"}
        aria-label={t("refresh", { name: title })} title={t("refresh", { name: title })}
        onClick={() => { restore.current = "refresh"; void run(); }}><RefreshCw aria-hidden /></Button>
    </div>
    {confirm ? <p role="alert" className={styles.delegationNotice}>
      <TriangleAlert aria-hidden />{purpose === "read" || purpose === "write"
        ? labels(`${purpose}.${action}`) : t(`impact.${action}`, { name: title })}
    </p> : readOnly ? <p role="status">{labels("readOnly")}</p> : <p>{labels(`${purpose}.description`)}</p>}
    {typeof state === "string" ? <p role={state === "loading" ? "status" : "alert"} className={styles.delegationNotice}>
      {state === "loading" ? <Spinner /> : <TriangleAlert aria-hidden />}{common(state)}
    </p> : state && <>
      {state.retry && !closed(action) && <p role="status">{common("retry", { action: t(action) })}</p>}
      {confirm ? <div className={styles.verificationButtons}>
        <Button ref={cancel} variant="secondary" onClick={() => setConfirm(undefined)}>{common("cancel")}</Button>
        <Button {...data("confirm", action)} aria-describedby={titleId} variant={action === "REVOKE" ? "danger" : "primary"} disabled={closed(action)}
          onClick={() => { restore.current = "refresh"; void run(action); }}>{t(`confirm.${action}`)}</Button>
      </div> : <div className={styles.verificationActions}>
        <GrantDetails plan={state.plan} title={common("details")} />
        <Button ref={trigger} {...data("action", action)} aria-describedby={titleId} variant="secondary" disabled={locked || closed(action)}
          loading={posting === action} onClick={() => setConfirm(action)}>{t(action)}</Button>
      </div>}
    </>}
  </section>;
}

function RoutePermitRow({ props, purpose, grant, locked, hidden }: {
  props: DeliveryProps; purpose: Purpose; grant: ReturnType<typeof useGrant>; locked: boolean; hidden: boolean;
}) {
  const { routes, timeline, credential } = props;
  const { state, posting, confirm, setConfirm, closed, run } = grant;
  const plan = grant.plan && isRoutePermit(grant.plan) ? grant.plan : undefined;
  const expire = useExpireEffectiveCredential();
  const read = useMemo(() => async (signal: AbortSignal) => !plan || plan.status === "INCOMPLETE" ? null :
    hostingPermission(routes, credential, timeline, purpose, signal), [plan, routes, credential, timeline, purpose]);
  const response = useProjectRead(read, () => expire(credential));
  const target = response?.data;
  const deadline = target?.scope?.expiresAt;
  const now = useBoundaryClock(target, deadline ? Date.parse(deadline) : undefined);
  const t = useTranslations("PipelineConsole.routePermits");
  const paired = useTranslations("PipelineConsole.routeHosting");
  const h = useTranslations("PipelineConsole.hostingObserver");
  const scopeText = useTranslations("PipelineConsole.hostingPermissions");
  const common = useTranslations("PipelineConsole.delegation");
  const title = t(purpose);
  const titleId = useId();
  const action = plan?.status === "UNBOUND" ? "BIND" : "REVOKE";
  const canPair = !!target && matchesPermit(timeline, purpose, target, now);
  const targetStatus = plan?.status === "INCOMPLETE" ? "INCOMPLETE" : !response ? "loading" :
    !target ? response.error === "denied" || response.error === "changed" ? response.error : "unavailable" :
    target.scope && !samePath(timeline, target.scope) ? "foreign" : target.status !== "ACTIVE" ? target.status :
    deadline && Date.parse(deadline) <= now ? "EXPIRED" : !canPair ? "STALE" :
    plan?.status === "ACTIVE" && (plan.targetBindingId !== target.bindingId || !sameScope(plan.targetScope, target.scope!))
      ? "changed" : "ACTIVE";
  const disabled = closed(action) || (action === "BIND" && targetStatus !== "ACTIVE");
  const scope = plan?.status === "ACTIVE" ? plan.targetScope : canPair ? target.scope : undefined;
  const question = useRef<HTMLParagraphElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const restore = useRef<"trigger" | "refresh" | null>(null);
  useEffect(() => {
    if (confirm) {
      restore.current = "trigger";
      question.current?.focus();
    } else if (restore.current && !posting && state !== "loading" && !locked) {
      (restore.current === "trigger" && !trigger.current?.disabled ? trigger.current : refresh.current)?.focus();
      restore.current = null;
    }
  }, [confirm, posting, state, locked]);

  if (hidden) return null;
  return <section className={styles.delegationScope} data-route-permit={purpose} aria-labelledby={titleId}>
    <div className={styles.poolHeading}>
      <div className={styles.verificationHeading}>
        <strong id={titleId}>{title}</strong>
        {plan && <Badge data-route-status={plan.status} role="status" status={plan.status === "ACTIVE" ? "info" :
          plan.status === "INCOMPLETE" ? "warning" : "neutral"}>{common(plan.status)}</Badge>}
      </div>
      {!confirm && <Button variant="ghost" iconOnly size="large" ref={refresh} aria-label={scopeText("refresh", { name: title })}
        data-pair-action="REFRESH" disabled={locked || state === "loading"}
        onClick={() => { restore.current = "refresh"; void run(); }}><RefreshCw aria-hidden /></Button>}
    </div>
    {typeof state === "string" ? <p role={state === "loading" ? "status" : "alert"} className={styles.delegationNotice}>
      {state === "loading" ? <Spinner /> : <TriangleAlert aria-hidden />}{state === "changed" ? paired("changed") : common(state)}
    </p> : state && plan && <>
      {confirm && <p tabIndex={-1} ref={question} role="alert" className={styles.delegationNotice}>
        <TriangleAlert aria-hidden />{t(action === "BIND" ? "bindQuestion" : "revokeQuestion", { name: title })}
      </p>}
      <div className={styles.verificationHeading} data-route-target={targetStatus}>
        <p>{paired("hosting")}</p>
        <Badge role="status" status={targetStatus === "ACTIVE" ? "info" : targetStatus === "loading" ? "neutral" : "warning"}>
          {plan.status === "INCOMPLETE" ? t("unchecked") : targetStatus === "STALE" ? scopeText("STALE") :
            targetStatus === "foreign" ? t("foreign") : paired(`target.${targetStatus}`)}
        </Badge>
      </div>
      {!confirm && state.revoked && <p role="status">{paired("revoked")}</p>}
      {targetStatus !== "loading" && (!confirm || disabled) && <p>{plan.status === "INCOMPLETE" ? paired("incomplete") :
        targetStatus === "denied" || targetStatus === "unavailable" ? paired("cannotRead") :
        targetStatus === "ACTIVE" ? (plan.status === "ACTIVE" ? t("paired") : t("eligible")) :
        plan.status === "ACTIVE" ? paired("noLongerPaired") :
        purpose === "rollback" && targetStatus === "STALE" && target?.status === "ACTIVE" ?
          t("source") : t("needsGrant")}</p>}
      {confirm && !scope && <>
        <p>{props.tenant} / {plan.projectId} / {plan.pipelineId}</p>
        <DeliveryScope plan={plan} />
      </>}
      {scope && <dl className={styles.deliveryScope}>
        {confirm && <>
          <div><dt>{h("account")}</dt><dd>{props.tenant}</dd></div>
          <div><dt>{scopeText("path")}</dt><dd>{scope.projectId} / {scope.pipelineId}</dd></div>
          <div><dt>{h("deployment")}</dt><dd>{plan.target.deploymentId}</dd></div>
          <div><dt>{h("target")}</dt><dd>{scope.applicationId} / {scope.component}</dd></div>
          <div><dt>{scopeText("repository")}</dt><dd>{scope.repository}</dd></div>
          <div><dt>{scopeText("pin")}</dt><dd><code>{scope.registryPin}</code></dd></div>
        </>}
        <div><dt>{t("authorized")}</dt><dd>{h("version", { generation: scope.generation, version: scope.resourceVersion })}
          {confirm && <><br />{scope.revisionId}</>}</dd></div>
        {scope.sourceGeneration && <div><dt>{scopeText("restore")}</dt><dd>
          {scopeText("generation", { generation: scope.sourceGeneration })}<br />{scope.sourceRevisionId}
        </dd></div>}
        <div><dt>{h("expires")}</dt><dd><UTC at={scope.expiresAt} /></dd></div>
      </dl>}
      {state.retry && (!state.retryTarget || state.retryTarget === target?.bindingId) && !disabled &&
        <p role="status">{common("retry", { action: t(action) })}</p>}
      {confirm ? <div className={styles.verificationButtons}>
        <Button variant="secondary" onClick={() => setConfirm(undefined)}>{common("cancel")}</Button>
        <Button data-pair-confirm={action} aria-describedby={titleId} variant={action === "REVOKE" ? "danger" : "primary"}
          disabled={locked || disabled} onClick={() => {
            restore.current = "refresh";
            void run(action, action === "BIND" ? target ?? undefined : undefined);
          }}>{action === "BIND" ? t("confirmBind") : common("confirm.REVOKE")}</Button>
      </div> : <div className={styles.verificationActions}>
        <GrantDetails plan={plan} title={common("details")} />
        <Button variant="secondary" ref={trigger} data-pair-action={action} aria-describedby={titleId}
          loading={posting === action} disabled={locked || disabled} onClick={() => setConfirm(action)}>{t(action)}</Button>
      </div>}
    </>}
  </section>;
}

function HostingPair({ plan, review, confirming }: {
  plan: Extract<DeliveryGrantPlan, { permission: "devops.delivery-route.hosting.observe" }>; review: TargetReview; confirming: boolean;
}) {
  const t = useTranslations("PipelineConsole.routeHosting");
  const labels = useTranslations("PipelineConsole.hostingObserver");
  const { target } = plan;
  const { data: detail, status } = review;
  const display = (value: string) => value.length > 20 && !confirming ? <Table.Identifier value={value} /> : value;
  const version = (v: { generation: number; resourceVersion: number }) =>
    labels("version", { generation: v.generation, version: v.resourceVersion });
  return <section data-route-target={status} className={styles.delegationScope}>
    <div className={styles.poolHeading}>
      <strong>{t("hosting")}</strong>
      <Badge role="status" status={status === "ACTIVE" ? "info" : status === "loading" ? "neutral" : "warning"}>{t(`target.${status}`)}</Badge>
    </div>
    <dl className={styles.deliveryScope}>
      <div><dt>{labels("deployment")}</dt><dd>{display(target.deploymentId)}</dd></div>
      <div><dt>{labels("target")}</dt><dd>{display(target.applicationId)} / {display(target.component)}</dd></div>
      <div><dt>{labels("registered")}</dt><dd>{version(target)}</dd></div>
      {detail && <div><dt>{labels("current")}</dt><dd>{version(detail)}</dd></div>}
      {detail?.expiresAt && <div><dt>{labels("expires")}</dt><dd><time dateTime={detail.expiresAt}>
        {detail.expiresAt.slice(0, 10)} <span>{detail.expiresAt.slice(11, 19)} UTC</span>
      </time></dd></div>}
    </dl>
    {status !== "loading" && <p>{status === "ACTIVE" ? t(plan.status === "ACTIVE" ? "paired" : "eligible")
      : status === "denied" || status === "unavailable" ? t("cannotRead")
        : plan.status === "ACTIVE" ? t("noLongerPaired") : t("needsGrant")}</p>}
  </section>;
}

function GrantDetails({ plan, title, compact }: { plan: Plan; title: string; compact?: boolean }) {
  const t = useTranslations("PipelineConsole.delegation");
  const route = useTranslations("PipelineConsole.deliveryDelegation");
  const paired = useTranslations("PipelineConsole.routeHosting");
  return <details className={styles.delegationDetails}>
    <summary>{title}</summary>
    {compact && <p>{("pipelineId" in plan ? route : t)("hint", { seconds: plan.sessionSeconds })}</p>}
    {"pipelineId" in plan && plan.permission !== "devops.delivery-route.discover" && <DeliveryScope plan={plan} />}
    <dl>
      {"pipelineId" in plan && <DeliveryReferences plan={plan} />}
      <div><dt>{t("permission")}</dt><dd><code>{plan.permission}</code></dd></div>
      <div><dt>{t("template")}</dt><dd><code>{plan.template.id} · v{plan.template.version}</code></dd></div>
      <div><dt>{t("digest")}</dt><dd><code>{plan.template.contentDigest}</code></dd></div>
      <div><dt>{t("workload")}</dt><dd><code>{plan.workloadId}</code></dd></div>
      {plan.bindingId && <div><dt>{t("binding")}</dt><dd><code>{plan.bindingId}</code></dd></div>}
      {(plan.permission === "devops.delivery-route.hosting.observe" || isRoutePermit(plan)) && plan.targetBindingId &&
        <div><dt>{paired("targetBinding")}</dt><dd><code>{plan.targetBindingId}</code></dd></div>}
    </dl>
  </details>;
}

function DeliveryScope({ plan }: { plan: DeliveryGrantPlan }) {
  const t = useTranslations("PipelineConsole.deliveryDelegation");
  const target = plan.target;
  return <dl className={styles.deliveryScope}>
    <div><dt>{t("executor")}</dt><dd>{plan.executorId}</dd></div>
    <div><dt>{t("package")}</dt><dd><code>{plan.package || "."}</code></dd></div>
    <div><dt>{t("repository")}</dt><dd>{plan.repository}</dd></div>
    <div><dt>{t("target")}</dt><dd>{target
      ? <>{target.applicationId} / {target.deploymentId} / {target.component}
        <p>{t("baseline", { generation: target.generation, version: target.resourceVersion })}</p></>
      : t("none")}</dd></div>
  </dl>;
}

function DeliveryReferences({ plan }: { plan: DeliveryGrantPlan }) {
  const t = useTranslations("PipelineConsole.deliveryDelegation");
  const labels = useTranslations("PipelineConsole");
  return <>
    <div><dt>{labels("delegation.source")}</dt><dd><code>{plan.sourceConnectionId}</code></dd></div>
    <div><dt>{t("repositoryBinding")}</dt><dd><code>{plan.repositoryBindingId}</code></dd></div>
    <div><dt>{labels("pipelineRevision")}</dt><dd><code>{plan.revisionDigest}</code></dd></div>
    <div><dt>{t("profile")}</dt><dd><code>{plan.profileDigest}</code></dd></div>
    <div><dt>{t("registryPin")}</dt><dd><code>{plan.registryPin}</code></dd></div>
  </>;
}

function DeliveryReadout({ snapshot }: { snapshot: DeliveryObservation }) {
  const t = useTranslations("PipelineConsole.deliveryDelegation");
  const common = useTranslations("PipelineConsole.delegation");
  return <dl className={styles.observation}>
    <div><dt>{t("version")}</dt><dd>v{snapshot.assignmentVersion}</dd></div>
    <div><dt>{t("connection")}</dt><dd>{common(snapshot.online ? "online" : "offline")}</dd></div>
    <div><dt>{common("schedule")}</dt><dd>{common(snapshot.paused ? "paused" : "running")}</dd></div>
    <div><dt>{t("executor")}</dt><dd>{t(snapshot.ready ? "ready" : "notReady")}</dd></div>
  </dl>;
}

function HeartbeatState({ plan }: { plan: PoolHeartbeatPlan | DeliveryHeartbeatPlan }) {
  const delivery = "pipelineId" in plan;
  const t = useTranslations(delivery ? "PipelineConsole.deliveryHeartbeat" : "PipelineConsole.poolHeartbeat");
  const warn = plan.state === "BLOCKED" || plan.state === "STALE" || plan.state === "WAITING_POOL";
  return <div role="status" className={styles.heartbeat} data-heartbeat-state={delivery ? undefined : plan.state}
    data-delivery-heartbeat-state={delivery ? plan.state : undefined}>
    <div className={styles.poolHeading}>
      <strong>{t("state")}</strong>
      <Badge status={warn ? "warning" : plan.state === "CURRENT" ? "success" : "neutral"}>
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
