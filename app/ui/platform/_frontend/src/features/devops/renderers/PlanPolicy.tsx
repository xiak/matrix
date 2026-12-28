"use client";

import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { History, RefreshCw } from "lucide-react";
import { Alert, Badge, Button, Dialog, FormField, Input } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import type { DeliveryRoutes } from "../repositories/delivery";
import { planPolicyClient, sameLimits, type PlanLimits, type PlanPolicy } from "../repositories/planPolicy";
import type { ResourceChoice } from "../repositories/provisioning";
import { useProjectRead } from "./useProjectRead";
import styles from "./PlanPolicy.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  salesClosed: boolean; onExpired(): void; onClose(): void;
};
type Query = { history?: { version: number; current: PlanPolicy }; changed?: boolean; saved?: PlanPolicy };
const fields = ["maxRequirements", "maxWindowMinutes"] as const;
const names = { maxRequirements: "policy-max-requirements", maxWindowMinutes: "policy-window-minutes" };

function integer(text: string, max: number) {
  return /^[1-9]\d*$/.test(text) && Number(text) <= max;
}

export default function PlanPolicyDialog({ routes, tenant, project, credential, salesClosed, onClose, onExpired }: Props) {
  const t = useTranslations("PlanPolicy");
  const id = useId();
  const client = useMemo(() => planPolicyClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const [query, setQuery] = useState<Query>({});
  const [edits, edit] = useState<Partial<Record<keyof PlanLimits, string>>>({});
  const [revision, setRevision] = useState("");
  const [reason, setReason] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [problem, fail] = useState<"denied" | "invalid" | "unknown">();
  const key = useRef<{ intent: string; token: string }>(undefined);
  const request = useRef<AbortController>(undefined);
  const heading = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const returnToAction = useRef(false);
  const input = useRef<HTMLInputElement>(null);
  const read = useMemo(() => async (signal: AbortSignal) => {
    const policy = await client.read(signal, query.history?.version);
    const saved = query.saved;
    // A receipt acknowledges the write. Only the current read confirms what is in effect.
    if (saved && (policy.version < saved.version || (policy.version === saved.version &&
        (policy.digest !== saved.digest || !sameLimits(policy.limits, saved.limits) || policy.reason !== saved.reason ||
         policy.activatedAt !== saved.activatedAt || policy.restoredFrom !== saved.restoredFrom)))) {
      throw new Error("PLAN_POLICY_READBACK_MISMATCH");
    }
    return policy;
  }, [client, query]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied" || error === "missing") key.current = undefined;
  });
  const policy = problem ? undefined : result?.data;
  const error = problem ?? result?.error;
  const history = query.history;
  const current = history?.current ?? policy;
  const value = (field: keyof PlanLimits) => edits[field] ?? String(policy?.limits[field] ?? "");
  const limits = { maxRequirements: Number(value("maxRequirements")), maxWindowMinutes: Number(value("maxWindowMinutes")) };
  const valid = policy && fields.every(field => integer(value(field), policy.platformLimits[field]));
  const modified = !!current && !sameLimits(current.limits, limits);
  const writable = !salesClosed && valid && modified;
  const action = history ? "RESTORE" : "ACTIVATE";
  const confirming = reason !== undefined;
  const historyValid = !!current && /^(0|[1-9]\d*)$/.test(revision) && Number(revision) < current.version;
  const changed = query.changed || (policy && query.saved && policy.version !== query.saved.version);
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => { heading.current?.focus(); }, [policy, error]);
  useEffect(() => {
    if (confirming) input.current?.focus();
    else if (returnToAction.current) {
      trigger.current?.focus();
      returnToAction.current = false;
    }
  }, [confirming]);

  function load(next: Query = {}) {
    edit({});
    setRevision("");
    setReason(undefined);
    fail(undefined);
    setQuery(next);
  }
  function dismiss() {
    if (busy) return;
    if (!confirming) return onClose();
    returnToAction.current = true;
    setReason(undefined);
  }
  async function submit() {
    if (request.current || !current || !writable || reason === undefined || !validText("reason", reason)) return;
    const controller = new AbortController();
    request.current = controller;
    const intent = JSON.stringify([current.version, current.digest, limits, history?.version, reason]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    setBusy(true);
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setBusy(false);
      setReason(undefined);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const saved = await client.save(current, limits, history?.version, reason, key.current.token, controller.signal);
      if (controller.signal.aborted) return;
      key.current = undefined;
      load({ saved });
    } catch (err) {
      if (controller.signal.aborted) return;
      const code = err instanceof HttpProblem ? err.status : 0;
      setReason(undefined);
      if (code === 401 || code === 403 || code === 404) {
        key.current = undefined;
        fail("denied");
        if (code === 401) onExpired();
      } else if (code === 409) {
        key.current = undefined;
        load({ changed: true });
      } else fail(code === 400 || code === 422 ? "invalid" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) { request.current = undefined; setBusy(false); }
    }
  }

  const footer = policy && <>
    {confirming ? <Button variant="secondary" disabled={busy} onClick={dismiss}>{t("cancel")}</Button> :
      history && <Button variant="secondary" data-policy-action="CURRENT" onClick={() => load()}>{t("current")}</Button>}
    {!salesClosed && (confirming ?
      <Button data-policy-confirm={action} loading={busy} disabled={!writable || !validText("reason", reason)}
        onClick={submit}>{t(history ? "confirmRestore" : "confirmActivate")}</Button> :
      <Button ref={trigger} data-policy-action={action} disabled={!writable} onClick={() => setReason("")}>
        {t(history ? "restore" : "activate")}
      </Button>)}
  </>;
  return <Dialog open title={t(confirming ? "confirmTitle" : "title")} busy={busy} footer={footer}
    closeLabel={t(confirming ? "cancel" : "close")} onClose={dismiss} loading={!result ? t("loading") : undefined}
    headerActions={!confirming && <Button variant="ghost" className={styles.refresh} size="small" iconOnly aria-label={t("refresh")} title={t("refresh")}
      data-policy-action="REFRESH" disabled={!result} onClick={() => load()}><RefreshCw aria-hidden /></Button>}>
    <div className={styles.content} data-policy-version={policy?.version} data-policy-source={policy?.source}>
      <div className={styles.summary} ref={heading} tabIndex={-1}>
        <strong>{project.name}{project.name !== project.id ? " · " + project.id : ""}</strong>
        {policy && <Badge status={history ? "neutral" : "info"}>
          {history ? t("historical") + " · " : ""}{t(policy.source)} · v{policy.version}
        </Badge>}
      </div>
      {error ? <Alert status="warning"><span role="alert">{t(error === "unavailable" && query.saved ? "unconfirmed" : error)}</span></Alert> :
        policy && current && <>
          {!confirming && changed && <Alert status="warning"><span role="alert">{t("changed")}</span></Alert>}
          {!confirming && query.saved && !changed && <p role="status">{t("verified", { version: policy.version })}</p>}
          <p className={styles.hint}>{t("scope")}</p>
          {confirming || history || salesClosed ? <dl className={styles.comparison}>
            {(confirming || history) && <div className={styles.hint}>
              <dt>{t("change", { version: current.version })}</dt>
              <dd>{history ? t("revision", { version: policy.version }) : t("proposal")}</dd>
            </div>}
            {fields.map(field => <div key={field}>
              <dt>{t(field)}</dt>
              <dd>{(confirming || history) && <>{current.limits[field]} → </>}<strong>{limits[field]}</strong></dd>
            </div>)}
          </dl> : <div className={styles.fields}>
            {fields.map(field => {
              const fieldId = id + field;
              const max = policy.platformLimits[field];
              const invalid = !integer(value(field), max);
              return <FormField key={field} id={fieldId} label={t(field)}
                hint={t("bounds", { current: policy.limits[field], max })} error={invalid && t("range", { max })}>
                <Input id={fieldId} name={names[field]} inputMode="numeric" autoComplete="off" required
                  aria-describedby={fieldId + (invalid ? "-error" : "-hint")} invalid={invalid}
                  value={value(field)} onChange={e => edit({ ...edits, [field]: e.currentTarget.value })} />
              </FormField>;
            })}
          </div>}
          {confirming ? <FormField label={t("reason")} id={id + "reason"} hint={t("reasonHint")}>
            <Input id={id + "reason"} ref={input} name="policy-reason" required autoComplete="off"
              aria-describedby={id + "reason-hint"} invalid={!!reason && !validText("reason", reason)} disabled={busy}
              value={reason} onChange={e => setReason(e.currentTarget.value)} />
          </FormField> : <>
            {policy.activatedAt && <div className={styles.record}>
              <p className={styles.hint}>{t("effective")} <time dateTime={policy.activatedAt} title={policy.activatedAt}>
                {policy.activatedAt.slice(0, 19).replace("T", " ")} UTC</time>
                {policy.restoredFrom !== undefined && " · " + t("restored", { version: policy.restoredFrom })}</p>
              <p>{policy.reason}</p>
            </div>}
            {history && <p className={styles.hint}>{t(!modified ? "same" : "restoreHint")}</p>}
            {!history && policy.version > 0 && <form className={styles.history} onSubmit={e => {
              e.preventDefault();
              if (historyValid) load({ history: { current, version: Number(revision) } });
            }}>
              <FormField id={id + "revision"} label={t("history")}>
                <Input id={id + "revision"} inputMode="numeric" name="policy-history-version" autoComplete="off"
                  value={revision} placeholder={policy.version === 1 ? "0" : "0 – " + (policy.version - 1)}
                  invalid={!!revision && !historyValid} onChange={e => setRevision(e.currentTarget.value)} />
              </FormField>
              <Button type="submit" variant="secondary" data-policy-action="HISTORY" disabled={!historyValid}>
                <History aria-hidden />{t("inspect")}
              </Button>
            </form>}
            <p className={styles.hint}>{t(salesClosed ? "closed" : "access")}</p>
          </>}
        </>}
    </div>
  </Dialog>;
}
