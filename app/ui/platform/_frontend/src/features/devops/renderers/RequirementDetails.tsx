"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { GitMerge, GitPullRequest } from "lucide-react";
import { Alert, Badge, Button, PageHeader, Spinner, Typography, UserReference } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { RequirementState } from "../domain/requirement";
import { deliveryClient, type ChangeReference, type DeliveryRoutes } from "../repositories/delivery";
import { requirementsClient, type Requirement } from "../repositories/requirements";
import { UtcTimestamp } from "./DirectoryTable";
import { RunDetails } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Source = {
  delivery: ReturnType<typeof deliveryClient>; project: string; onExpired(): void; onDenied(): void;
};

export function State({ value }: { value: RequirementState }) {
  const t = useTranslations("Requirements");
  const tone = value === "ACCEPTED" ? "success" : value === "REVIEWED" ? "info" :
    value === "DEFECT" ? "danger" : value === "RETURNED" ? "warning" : "neutral";
  return <Badge status={tone}>{t(value)}</Badge>;
}

export function Details({ item, busy, inspect, check }: {
  item: Requirement; busy: boolean; inspect(ref: ChangeReference): void; check?(): void;
}) {
  const t = useTranslations("Requirements");
  return <div className={styles.split}>
    <section className={styles.content}>
      <Typography.Title level={2} as="h3">{item.title}</Typography.Title>
      {item.jira && <div className={styles.row} data-jira-source={item.jira.key}>
        <strong>{t("jira.source")} · {item.jira.key}</strong><Badge status="info">{item.jira.status}</Badge>
        <span>{item.jira.updatedAt}</span></div>}
      <section><h4>{t("design")}</h4><p>{item.design}</p></section>
      <section><h4>{t("criteria")}</h4><p>{item.criteria}</p></section>
      <section>
        <div className={styles.header}>
          <h4>{t("selectedChanges")} · {item.changes.length}</h4>
          {check && <Button variant="secondary" size="small" data-action="integration-review" aria-haspopup="dialog"
            disabled={busy} onClick={check}><GitMerge aria-hidden />{t("integration.title")}</Button>}
        </div>
        {!item.changes.length && <p>{t("noChanges")}</p>}
        {item.changes.map((ref) => <div key={ref.runId} className={styles.reference}
          data-run-id={ref.runId} data-pipeline-id={ref.pipelineId}>
          <GitPullRequest aria-hidden />
          <div><strong>{ref.pipelineId}</strong>
            <details><summary>{t("trace")} · …{ref.runId.slice(-10)}</summary>
              <code>{ref.runId}</code><code>{ref.inputDigest}</code></details>
          </div>
          <Button variant="secondary" size="small" data-action="change-evidence" disabled={busy}
            onClick={() => inspect(ref)}>{t("evidence")}</Button>
        </div>)}
      </section>
    </section>
    <aside className={styles.meta}>
      <h4>{t("plan")}</h4>
      <dl>
        <div><dt>{t("release")}</dt><dd>{item.release}</dd></div>
        <div><dt>{t("planDate")}</dt><dd><UtcTimestamp precision="minute" value={item.plannedAt} /></dd></div>
        <div><dt>{t("risk")}</dt><dd><Badge status={item.risk === "HIGH" ? "danger" : item.risk === "MEDIUM" ? "warning" : "neutral"}>
          {t(item.risk)}</Badge></dd></div>
        <div><dt>{t("owner")}</dt><dd><UserReference label={t("owner")} userId={item.owner}
          username={item.actors?.find((person) => person.id === item.owner)?.username} /></dd></div>
      </dl>
      <h4>{t("revision")}</h4>
      <dl>
        <div><dt>{t("operation")}</dt><dd>{t(item.action)}</dd></div>
        <div><dt>{t("actor")}</dt><dd><UserReference label={t("actor")} userId={item.actor}
          username={item.actors?.find((person) => person.id === item.actor)?.username} /></dd></div>
        <div><dt>{t("updatedAt")}</dt><dd><UtcTimestamp precision="minute" value={item.updatedAt} /></dd></div>
      </dl>
      {item.reason && <p>{item.reason}</p>}
    </aside>
  </div>;
}

export function ChangeDetails({ source, reference, onBack }: { source: Source; reference: ChangeReference; onBack(): void }) {
  const t = useTranslations("Requirements");
  const back = useRef<HTMLButtonElement>(null);
  useEffect(() => { back.current?.focus(); }, []);
  const { delivery, project } = source;
  const request = useMemo(() => (signal: AbortSignal) => delivery.change(project, reference, signal), [delivery, project, reference]);
  const result = useProjectRead(request, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  });
  return <>
    <PageHeader title={reference.pipelineId} back={{ ref: back, action: "back-evidence", label: t("returnDetails"), onClick: onBack }} />
    {!result ? <Spinner /> : result.data ?
      <RunDetails pending={false} readLog={delivery.log} onExpired={source.onExpired} review={{ evidence: result.data }} /> :
      <Alert status="warning">{t(result.error)}</Alert>}
  </>;
}

export function TaskRequirement({ tenant, project, credential, routes, link, backLabel, onBack, onExpired, onDenied }: {
  tenant: string; project: string; credential: string; routes: DeliveryRoutes;
  link: { id: string; title: string; version: number; latest: number };
  backLabel: string; onBack(): void; onExpired(): void; onDenied(): void;
}) {
  const t = useTranslations("Requirements");
  const task = useTranslations("DevelopmentTasks");
  const [current, showCurrent] = useState(false);
  const [evidence, inspect] = useState<ChangeReference>();
  const [revision, reload] = useState(0);
  const { id, title, version, latest } = link;
  const delivery = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  const read = useMemo(() => async (signal: AbortSignal) => {
    const api = requirementsClient(tenant, project, credential, routes);
    const item = await api.get(id, current ? undefined : version, signal);
    if (current ? item.version < latest : item.title !== title) throw new HttpProblem(409, "TASK_REQUIREMENT_CHANGED");
    return item;
  }, [tenant, project, credential, routes, current, id, title, version, latest]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const item = result?.data;
  if (item && evidence) return <section className={styles.workspace}>
    <ChangeDetails source={{ delivery, project, onExpired, onDenied }} reference={evidence}
      onBack={() => { inspect(undefined); reload(v => v + 1); }} />
  </section>;
  return <article className={styles.workspace} data-task-requirement={id} data-requirement-version={item?.version}>
    <PageHeader focus title={task(current ? "currentRequirement" : "linkedRequirement")}
      scrollKey={id + (current ? "/current" : "/linked")}
      back={{ action: "back-task", label: backLabel, onClick: onBack }}
      context={item && <><State value={item.state} /><span>{item.id} · v{item.version}</span></>}
      refresh={{ action: "reload-requirement", label: t("refresh"), refreshing: !result, onClick: () => reload(v => v + 1) }}
      actions={latest > version && (item || current) && <Button variant="secondary" size="small"
        data-action="switch-requirement" onClick={() => showCurrent(!current)}>
        {current ? task("returnLinked", { version }) : task("showCurrent")}
      </Button>} />
    {!result ? <Spinner /> : result.data ? <Details item={result.data} busy={false} inspect={inspect} /> :
      <Alert status="warning" role="alert">{t(result.error)}</Alert>}
  </article>;
}
