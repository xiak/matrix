"use client";

import { useMemo, useState, type ReactNode, type RefObject } from "react";
import { useTranslations } from "next-intl";
import { CalendarDays, Search } from "lucide-react";
import { Alert, Badge, Button, Dialog, FormField, Input, Spinner } from "@ui/xiak";
import { validText } from "../domain/requirement";
import { planStatusAt, preparePlan, type PlanStatus, type ReleasePlan } from "../domain/releasePlan";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { PlanNodeResult, ReleaseFlow } from "../repositories/releaseFlow";
import { TaskProof } from "./ReleasePlanTasks";
import { requirementsClient } from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import { useBoundaryClock } from "./useBoundaryClock";
import styles from "./ReleaseComposer.module.css";

export function usePlanStatus(flow?: ReleaseFlow) {
  const now = useBoundaryClock(flow, flow?.plan && Date.parse(flow.plan.opensAt),
    flow?.plan && Date.parse(flow.plan.closesAt), flow?.expiresAt ? Date.parse(flow.expiresAt) : undefined);
  return flow && planStatusAt(flow, now);
}

function Stamp({ at }: { at: string }) {
  return <time dateTime={at} title={at}>{at.slice(0, 19).replace("T", " ")} UTC</time>;
}

export function PlanEvidence({ check, plan }: { check: PlanNodeResult; plan: ReleasePlan }) {
  const t = useTranslations("ReleaseFlow.tasks");
  return <section className={styles.pinnedTask} data-plan-node={check.nodeId} data-plan-status={check.status}>
    <div className={styles.line}>
      <strong><bdi>{check.name}</bdi> · v{check.version}</strong>
      <Badge status={check.status === "BLOCKED" ? "warning" : "success"}>{t(check.status)}</Badge>
    </div>
    <span>{t("limit", { count: check.minimumPipelines })}</span>
    {check.failedIds.length > 0 && <>
      <strong>{t("failed", { count: check.failedIds.length })}</strong>
      <ul>{check.failedIds.map(id => <li key={id} data-failed-id={id}>
        <bdi>{id}</bdi> · v{plan.requirements.find(row => row.id === id)!.version}
      </li>)}</ul>
    </>}
    <div className={styles.line}>
      <TaskProof pin={check} />
      <details className={styles.proof}><summary>{t("input")}</summary><code>{check.inputDigest}</code></details>
    </div>
  </section>;
}

export function FrozenPlan({ plan, status, state, checks }: {
  plan: ReleasePlan; status: PlanStatus; state: ReleaseFlow["state"]; checks?: PlanNodeResult[];
}) {
  const t = useTranslations("ReleasePlan");
  return <section className={styles.snapshot} data-plan-status={status} aria-label={t("title")}>
    <div className={styles.line}>
      <CalendarDays aria-hidden /><strong>{plan.release}</strong>
      <Badge status={status === "OPEN" ? "success" : status === "CHANGED" || status === "EXPIRED" ? "warning" : "neutral"}>
        {t(status)}</Badge>
      <span><Stamp at={plan.opensAt} /> – <Stamp at={plan.closesAt} /></span>
    </div>
    {(state === "WAITING_APPROVAL" || status !== "UPCOMING" && status !== "OPEN") && <p>{t(`hint.${status}`)}</p>}
    {checks?.map(check => <PlanEvidence key={check.nodeId} plan={plan} check={check} />)}
    <details>
      <summary>{t("frozen", { count: plan.requirements.length })}</summary>
      <ul>{plan.requirements.map((entry) => <li key={entry.id}>{entry.id} · v{entry.version}</li>)}</ul>
    </details>
  </section>;
}

export function PlanStart({ project, tenant, credential, routes, header, children, dismiss, onExpired, confirm }: {
  project: string; tenant: string; credential: string; routes: DeliveryRoutes; header: RefObject<HTMLElement | null>;
  children: ReactNode; dismiss(): void; onExpired(): void; confirm(plan: ReleasePlan): void;
}) {
  const t = useTranslations("ReleasePlan");
  const f = useTranslations("ReleaseFlow");
  const r = useTranslations("Requirements");
  const [release, setRelease] = useState("");
  const [query, search] = useState<string>();
  const [attempt, reload] = useState(0);
  const [opens, open] = useState("");
  const [closes, close] = useState("");
  const request = useMemo(() => async (signal: AbortSignal) => query ?
    requirementsClient(tenant, project, credential, routes).list(undefined, undefined, signal, query) : null,
  [tenant, project, credential, routes, query]);
  const result = useProjectRead(request, onExpired, undefined, 0, attempt);
  const page = query === release ? result?.data : undefined;
  const now = useBoundaryClock(page, opens ? Date.parse(opens + "Z") - 86400000 : undefined,
    closes ? Date.parse(closes + "Z") : undefined);
  const prepared = page && preparePlan(release, opens, closes, page, now);
  const valid = validText("release", release);
  const loading = !!query && !result;
  function lookup() {
    if (!valid || loading) return;
    search(release);
    reload(attempt + 1);
  }
  return <Dialog open title={t("start")} closeLabel={f("dismiss")} fallbackFocusRef={header} size="wide" onClose={dismiss}
    footer={<><Button variant="secondary" onClick={dismiss}>{f("dismiss")}</Button>
      <Button data-confirm="START" disabled={!prepared || typeof prepared === "string"}
        onClick={() => {
          if (!page) return;
          const current = preparePlan(release, opens, closes, page, Date.now());
          if (typeof current !== "string") confirm(current);
        }}>{f("START")}</Button></>}>
    <div className={styles.planLayout}>
    <div className={styles.planForm}>
      <p>{t("instructions")}</p>
      <div className={styles.versionLookup}>
        <FormField label={r("release")} id="plan-release">
          <Input name="plan-release" id="plan-release" autoComplete="off" placeholder={t("placeholder")} value={release}
            invalid={!!release && !valid} required onChange={(e) => { setRelease(e.currentTarget.value); search(undefined); }}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.nativeEvent.isComposing) { e.preventDefault(); lookup(); } }} />
        </FormField>
        <Button data-action="load-plan" variant="secondary" disabled={!valid || loading} onClick={lookup}>
          {loading ? <Spinner /> : <Search aria-hidden />}{t("lookup")}</Button>
      </div>
      {release && !valid && <Alert status="warning">{r("textError", { count: 64 })}</Alert>}
      {query && result?.error && <Alert status="warning">{r(result.error)}</Alert>}
      <div className={styles.windowFields}>
        <FormField label={t("opensAt")} id="plan-opens-at">
          <Input name="plan-opens-at" type="datetime-local" id="plan-opens-at" required step="1" value={opens}
            onChange={(e) => open(e.currentTarget.value)} />
        </FormField>
        <FormField label={t("closesAt")} id="plan-closes-at">
          <Input name="plan-closes-at" type="datetime-local" id="plan-closes-at" required step="1" value={closes}
            onChange={(e) => close(e.currentTarget.value)} />
        </FormField>
      </div>
      <p>{t("rules")}</p>
      {page && <>
        <strong>{t("included", { count: page.items.length })}</strong>
        {prepared && <div role="status" data-plan-check={typeof prepared === "string" ? prepared : "ready"}>
          {typeof prepared === "string" ? <Alert status={prepared === "enterWindow" ? "info" : "warning"}>{t(prepared)}</Alert> :
            <p>{t("ready")}</p>}
        </div>}
        <ul className={styles.planRows}>{page.items.map((item) => {
          const outside = opens && closes && (Date.parse(item.plannedAt) < Date.parse(opens + "Z") ||
            Date.parse(item.plannedAt) >= Date.parse(closes + "Z"));
          return <li key={item.id} data-plan-requirement={item.id}>
            <div><strong>{item.title}</strong><p>{item.id} · v{item.version} · <Stamp at={item.plannedAt} /></p></div>
            <Badge status={item.state !== "REVIEWED" || outside ? "warning" : "neutral"}>
              {item.state === "REVIEWED" && outside ? t("outOfWindow") : r(item.state)}</Badge>
          </li>;
        })}</ul>
      </>}
    </div>
    {children}
    </div>
  </Dialog>;
}
