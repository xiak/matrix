"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Activity, Bell, RotateCcw, ShieldCheck } from "lucide-react";
import { Alert, Badge, Button, Dialog, EmptyState, NativeSelect, PageHeader, Spinner, Table, TableToolbar } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { watchClient, type WatchResult } from "../repositories/deploymentWatch";
import { UtcTimestamp } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";
import watch from "./DeploymentWatch.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; pipelines: ResourceChoice[];
  initialPipeline?: string; salesClosed: boolean; backLabel: string; onBack(): void; onExpired(): void;
};

export default function DeploymentWatch(props: Props) {
  const [selected, select] = useState(props.initialPipeline);
  const current = props.pipelines.find(p => p.id === selected) ?? props.pipelines[0];
  return <Monitor key={current?.id} {...props} current={current} select={select} />;
}

function Monitor({ routes, tenant, credential, project, pipelines, salesClosed, current, select, backLabel, onBack, onExpired }:
  Props & { current?: ResourceChoice; select(id: string): void }) {
  const t = useTranslations("DeploymentWatch");
  const r = useTranslations("Requirements");
  const top = useRef<HTMLElement>(null);
  const active = useRef<AbortController | null>(null);
  const [revision, refresh] = useState(0);
  const [confirm, ask] = useState<WatchResult>();
  const [pending, busy] = useState(false);
  const [failure, fail] = useState<"denied" | "changed" | "uncertain">();
  const id = current?.id;
  const client = useMemo(() => id ? watchClient(routes, tenant, credential, project.id, id) : undefined,
    [routes, tenant, credential, project.id, id]);
  const result = useProjectRead(failure ? undefined : client?.read, onExpired, undefined, 0, revision);
  const data = result?.data;
  const confirming = data && confirm === data && !salesClosed;
  useEffect(() => {
    top.current?.focus();
    return () => { active.current?.abort(); };
  }, [client]);
  useEffect(() => {
    if (!data || pending) return;
    const wait = data.deadline === undefined ? 30000 : Math.max(0, data.deadline - performance.now());
    const interval = ["QUEUED", "ROLLING_BACK", "VERIFYING", "DEPLOYING"].includes(data.state) ? 5000 : 30000;
    const reload = () => { ask(undefined); refresh(n => n + 1); };
    const timer = setTimeout(reload, confirming ? wait : Math.min(wait, interval));
    const revisit = () => { if (!document.hidden) reload(); };
    document.addEventListener("visibilitychange", revisit);
    return () => { clearTimeout(timer); document.removeEventListener("visibilitychange", revisit); };
  }, [data, pending, confirming]);
  async function submit() {
    if (!confirming || !client || !data.rollback || active.current) return;
    ask(undefined);
    if (data.deadline === undefined || performance.now() >= data.deadline) { refresh(n => n + 1); return; }
    const controller = new AbortController();
    active.current = controller;
    busy(true);
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      await client.rollback(data.rollback, controller.signal);
      refresh(n => n + 1);
    } catch (error) {
      const status = error instanceof HttpProblem ? error.status : 0;
      fail(status === 401 || status === 403 ? "denied" : status === 409 || status === 404 ? "changed" : "uncertain");
      if (status === 401) onExpired();
    } finally {
      clearTimeout(timer);
      busy(false);
      active.current = null;
    }
  }
  return <section className={styles.workspace} data-deployment-watch={project.id} ref={top} tabIndex={-1} aria-label={t("title")}>
    <PageHeader title={t("title")} context={project.name} back={{ label: backLabel, onClick: onBack, disabled: pending }}
      refresh={current && !pending ? { action: "refresh-watch", label: r("refresh"), refreshing: !result && !failure,
        onClick: () => { ask(undefined); fail(undefined); refresh(n => n + 1); } } : undefined} />
    {current && <TableToolbar variant="plain" controls={<NativeSelect name="watch-pipeline" value={id} disabled={pending}
      aria-label={t("pipeline")} onChange={event => select(event.currentTarget.value)}>
      {pipelines.map(p => <option key={p.id} value={p.id}>{p.name}{p.name === p.id ? "" : " · " + p.id}</option>)}
    </NativeSelect>} />}
    {failure ? <Alert status="warning">{t(failure)}</Alert> : result?.error ? <Alert status="warning">{r(result.error)}</Alert> :
      current && (!result || pending) ? <Spinner /> : !data ?
      <EmptyState compact icon={<Activity />} title={t(current ? "noReceipt" : "noPipeline")} /> :
      <Evidence data={data} request={!salesClosed && data.rollback ? () => ask(data) : undefined} />}
    {confirming && <Dialog open title={t("confirm")} closeLabel={t("cancel")} onClose={() => ask(undefined)}
      footer={<><Button variant="secondary" onClick={() => ask(undefined)}>{t("cancel")}</Button>
        <Button data-confirm="watch-rollback" variant="danger" onClick={submit}>{t("submit")}</Button></>}>
      <div className={watch.confirm}><strong>{project.name} / {current?.name}</strong>
        <p>{t("target", { name: data.impact.target.deploymentId, generation: data.item.handoff!.generation })}</p>
        <p>{t("revert", { before: data.impact.target.revisionId, after: data.item.handoff!.previousRevisionId })}</p>
        <p>{t("risk")}</p>
      </div>
    </Dialog>}
  </section>;
}

function Evidence({ data, request }: { data: WatchResult; request?: () => void }) {
  const t = useTranslations("DeploymentWatch");
  const { state, observation: v, item, impact: { target, component } } = data;
  const h = item.handoff!;
  const alert = v.alert;
  const ok = state === "HEALTHY" || state === "RECOVERED";
  const failed = state.endsWith("_FAILED");
  const severity = state === "ALERT" ? alert?.severity === "CRITICAL" ? "danger" : "warning" :
    failed ? "danger" : ok ? "success" : state === "DRIFT" || state === "UNKNOWN" ? "warning" : "info";
  return <div className={watch.monitor} data-watch-state={state}>
    <header className={styles.header}>
      <div className={styles.row}>
        <strong>{target.applicationId} / {target.deploymentId}</strong>
        <Badge status={severity}>{t(`state.${state}`)}</Badge>
        <span>{t("generation", { generation: target.generation })}</span>
      </div>
      {request && <Button variant="secondary" data-action="watch-rollback" aria-haspopup="dialog" onClick={request}>
        <RotateCcw aria-hidden />{t("rollback")}</Button>}
    </header>
    <p>{t(`help.${state}`)}</p>
    <div className={watch.columns}>
      <section>
        <h3><Activity aria-hidden />{t("probes")}</h3>
        <dl>
          <dt>{t("component")}</dt><dd>{component?.name ?? "—"}</dd>
          <dt>{t("replicas")}</dt><dd>{component?.replicas ?? "—"}</dd>
          <dt>{t("checked")}</dt><dd><UtcTimestamp value={v.checkedAt} /></dd>
          {v.sampledAt && <><dt>{t("sampled")}</dt><dd><UtcTimestamp value={v.sampledAt} /></dd></>}
        </dl>
      </section>
      <section>
        <h3><Bell aria-hidden />{t("alert")}</h3>
        {!alert ? <p>{t("noAlert")}</p> : <>
          <div className={styles.row}>
            <Badge status={alert.recoveredAt ? "neutral" : alert.severity === "CRITICAL" ? "danger" : "warning"}>
              {t(alert.recoveredAt ? "closed" : alert.severity)}</Badge>
            {t(`reason.${alert.reason}`)}
          </div>
          <dl>
            <dt>{t("opened")}</dt><dd><UtcTimestamp value={alert.openedAt} /></dd>
            <dt>{t("last")}</dt><dd><UtcTimestamp value={alert.lastSeenAt} /></dd>
            {alert.recoveredAt && <><dt>{t("cleared")}</dt><dd><UtcTimestamp value={alert.recoveredAt} /></dd></>}
            <dt>{t("incident", { generation: alert.generation })}</dt><dd><Table.Identifier value={alert.id} /></dd>
          </dl>
        </>}
      </section>
      <section>
        <h3><ShieldCheck aria-hidden />{t("verification")}</h3>
        <p>{t("policy")}</p>
        <dl>
          <dt>{t("passed")}</dt><dd data-watch-passes="">{ok ? 2 : state === "VERIFYING" && v.sampledAt &&
            Date.parse(v.sampledAt) > Date.parse(item.observedAt) ? 1 : 0} / 2</dd>
          {ok && v.previousHealthyAt && <><dt>{t("first")}</dt><dd><UtcTimestamp value={v.previousHealthyAt} /></dd></>}
          {ok && v.validUntil && <><dt>{t("valid")}</dt><dd><UtcTimestamp value={v.validUntil} /></dd></>}
        </dl>
      </section>
    </div>
    <details className={watch.trace}>
      <summary>{t("trace")} · MR !{item.candidate.changeNumber}</summary>
      <dl>
        <dt>{t("run")}</dt><dd><Table.Identifier value={item.candidate.runId} /></dd>
        <dt>{t("receipt")}</dt><dd>{item.phase} · {t("generation", { generation: h.generation })} · <UtcTimestamp value={item.observedAt} /></dd>
        <dt>{t("revision")}</dt><dd>{h.applicationRevisionId ?? "—"}</dd>
        <dt>{t("previous")}</dt><dd>{h.previousRevisionId}</dd>
        <dt>{t("current")}</dt><dd>{target.revisionId}</dd>
        <dt>{t("operation")}</dt><dd>{h.operationId ?? "—"}</dd>
        <dt>{t("artifact")}</dt><dd>{component && <Table.Identifier value={component.artifactDigest} />}</dd>
      </dl>
    </details>
  </div>;
}
