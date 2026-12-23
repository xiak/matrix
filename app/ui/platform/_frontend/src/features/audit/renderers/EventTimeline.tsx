"use client";

import { useEffect, useRef, useState } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { Alert, Badge, Button, Card, ContentPage, FormField, Input, Select, Table, TableSkeleton, Typography } from "@ui/xiak";
import { exchange, timeline, subscriptionName, type Timeline, type Subscription, type Producer } from "../repositories/eventExchange";
import styles from "./AuditWorkspace.module.css";

const created = "com.xiak.matrix.installation.created.v1";
const ready = "com.xiak.matrix.installation.ready.v1";
const completed = "com.xiak.matrix.pipeline-run.completed.v1";
type Props = { credential: string; tenantId: string; onBack: () => void };

export function EventTimeline({ credential, tenantId, onBack }: Props) {
  const t = useTranslations("AuditService.events");
  const format = useFormatter();
  const expire = useExpireEffectiveCredential();
  const [page, setPage] = useState<Timeline>();
  const [producer, setProducer] = useState<Producer>("PAAS");
  const [status, setStatus] = useState<Subscription>();
  const [name, setName] = useState("default");
  const [names, setNames] = useState<string[]>([]);
  const [transport, setTransport] = useState("postgres");
  const [rate, setRate] = useState("20");
  const [limit, setLimit] = useState("25");
  const validName = subscriptionName.test(name);
  const validRate = /^[1-9]\d?$|^100$/.test(rate);
  const validLimit = /^[1-9]\d{0,2}$|^1000$/.test(limit);
  const [filter, setFilter] = useState(created);
  const [prefix, setPrefix] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [attempt, setAttempt] = useState<{ cursor?: string }>({});
  const [confirm, setConfirm] = useState(false);
  const active = useRef<symbol | undefined>(undefined);

  useEffect(() => {
    const id = Symbol();
    active.current = id;
    timeline(credential, tenantId, attempt.cursor).then((data) => {
      if (active.current === id) setPage(data);
    }, (err) => {
      if (active.current !== id) return;
      if (err instanceof HttpProblem && err.status === 401) expire(credential);
      setError(t("readError"));
    }).finally(() => { if (active.current === id) setBusy(false); });
    return () => { active.current = undefined; };
  }, [attempt, credential, tenantId, expire, t]);

  function reload(cursor?: string) {
    setConfirm(false);
    setStatus(undefined);
    setPage(undefined);
    setError("");
    setBusy(true);
    setAttempt({ cursor });
  }

  function selectRoute(nextName: string, nextProducer: Producer = producer) {
    if (nextProducer !== producer) setNames([]);
    setName(nextName);
    setProducer(nextProducer);
    setStatus(undefined);
    setConfirm(false);
    setError("");
    setPrefix("");
    setFilter(nextProducer === "PAAS" ? created : completed);
    setTransport("postgres");
    setRate("20");
    setLimit("25");
  }

  async function run(command: string, deliveryId?: string) {
    if (busy || !validName) return;
    const id = Symbol();
    active.current = id;
    setBusy(true);
    setConfirm(false);
    setError("");
    try {
      const request = command === "status" ? { command } : {
        command, requestId: crypto.randomUUID(), revision: status?.revision || undefined, deliveryId,
        ...(command === "preview" ? { destination: "timeline.v1", eventType: filter, subjectPrefix: prefix || undefined, transport, ratePerSecond: Number(rate) } : {}),
        ...(command === "startReplay" ? { replayLimit: Number(limit) } : {}),
        ...(command === "advanceReplay" || command === "cancelReplay" ? { replayId: status?.replay?.id } : {})
      };
      const data = await exchange(credential, tenantId, producer, name, request);
      if (active.current !== id) return;
      setStatus(data);
      setNames(data.subscriptions);
      setTransport(data.transport);
      setRate(String(data.ratePerSecond));
      if (data.eventType) {
        setFilter(data.eventType);
        setPrefix(data.subjectPrefix ?? "");
      }
    } catch (err) {
      if (active.current !== id) return;
      if (err instanceof HttpProblem && err.status === 401) expire(credential);
      if (err instanceof HttpProblem && err.status === 429) {
        setError(t("limited"));
        return;
      }
      setNames([]);
      setStatus(undefined);
      const unavailable = err instanceof HttpProblem && [401, 403, 404].includes(err.status);
      if (unavailable && err.status !== 404) setPage(undefined);
      setError(t(unavailable ? "restricted" : "commandError"));
    } finally {
      if (active.current === id) setBusy(false);
    }
  }

  const action = (command: Parameters<typeof t>[0], deliveryId?: string) => <Button key={command} disabled={busy || !validName ||
    (command === "preview" && !validRate) || (command === "startReplay" && !validLimit)} variant="secondary" onClick={() => void run(command, deliveryId)}>{t(command)}</Button>;
  const state = status?.state;
  return <section className={styles.stack}>
    <ContentPage.Heading title={t("title")} scrollKey="audit-timeline" back={{ label: t("back"), onClick: onBack }} focus />
    <Card>
      <Card.Header className={styles.directoryHeader}>
        <Typography.Title as="h2" level={3}>{t("facts")}</Typography.Title>
        <div className={styles.queryBar}>
          <Button variant="secondary" disabled={busy} onClick={() => reload()}>{t("refresh")}</Button>
          {page?.nextCursor && <Button disabled={busy} onClick={() => reload(page.nextCursor)}>{t("next")}</Button>}
        </div>
      </Card.Header>
      <Card.Body className={styles.stack}>
        <Typography.Text tone="muted">{t("notice")}</Typography.Text>
        {error && <Alert status="danger" role="alert">{error}</Alert>}
        {!page && busy && <TableSkeleton rows={3} />}
        {page && (page.entries.length ? <Table aria-label={t("facts")} className={styles.auditTable}>
          <thead><tr>{(["phase", "target", "reference", "time"] as const).map((key) => <th key={key} scope="col">{t(key)}</th>)}</tr></thead>
          <tbody>{page.entries.map((e, i) => <tr key={e.requestId + e.action + i}>
            <td><Badge status={e.outcome ? (e.outcome === "SUCCEEDED" ? "success" : "warning") : e.result === "DENIED" ? "danger" : e.result === "ACCEPTED" ? "info" : "success"}>
              {e.outcome ? t("run") + " · " + e.outcome : t(e.result === "DENIED" ? "denial" : e.result === "ACCEPTED" ? "created" : "ready")}
            </Badge></td>
            <td>{e.resourceId || e.decisionId}</td><td>{e.operationId || e.requestId}</td>
            <td>{format.dateTime(new Date(e.occurredAt), { dateStyle: "short", timeStyle: "medium" })}</td>
          </tr>)}</tbody>
        </Table> : <Typography.Text>{t("empty")}</Typography.Text>)}
      </Card.Body>
    </Card>
    {page && <Card>
      <Card.Header><Typography.Title as="h2" level={3}>{t("subscription")}</Typography.Title></Card.Header>
      <Card.Body className={styles.stack}>
        <Typography.Text tone="muted">{t("boundary")}</Typography.Text>
        <div className={styles.subscriptionControls}>
          <FormField label={t("source")}><Select disabled={busy} aria-label={t("source")} options={[{ value: "PAAS", label: t("service") }, { value: "DEVOPS", label: "DevOps" }]} value={producer} onValueChange={v => selectRoute("default", v as Producer)} /></FormField>
          {names.length > 0 && <FormField label={t("existing")}><Select disabled={busy} aria-label={t("existing")} options={names.map(value => ({ value, label: value }))} value={names.includes(name) ? name : ""} onValueChange={v => selectRoute(v)} /></FormField>}
          <FormField label={t("name")} hint={!validName ? t("nameHint") : undefined}><Input aria-label={t("name")} disabled={busy} maxLength={32} value={name} onChange={e => selectRoute(e.target.value)} /></FormField>
          {action("status")}
          {status && <Badge>{t(status.state)} · {status.revision}</Badge>}
        </div>
        {status?.eventType && <Typography.Text>{status.eventType} · {status.subjectPrefix || t("all")} → {status.destination} · {status.transport === "postgres" ? "PostgreSQL" : "JetStream"} · {t("rateSummary", { count: status.ratePerSecond })}</Typography.Text>}
        {status?.canOperate && (state === "VERIFIED" || state === "PREVIEWED") && <div className={styles.subscriptionControls}>
          <FormField label={t("phase")}><Select disabled={busy} aria-label={t("phase")} options={producer === "PAAS" ? [{ value: created, label: t("created") }, { value: ready, label: t("ready") }] : [{ value: completed, label: t("run") }]} value={filter} onValueChange={setFilter} /></FormField>
          <FormField label={t("prefix")}><Input disabled={busy} aria-label={t("prefix")} maxLength={128} value={prefix} onChange={(e) => setPrefix(e.target.value)} /></FormField>
          <FormField label={t("transport")}><Select aria-label={t("transport")} disabled={busy} options={[{ value: "postgres", label: "PostgreSQL" }, ...(status.jetStreamEnabled ? [{ value: "jetstream", label: "JetStream" }] : [])]} value={transport} onValueChange={setTransport} /></FormField>
          <FormField label={t("rate")}><Input aria-label={t("rate")} inputMode="numeric" disabled={busy} maxLength={3} value={rate} onChange={e => setRate(e.target.value)} /></FormField>
          {action("preview")}
        </div>}
        <div className={styles.queryBar}>
          {status?.canApprove && state === "PREVIEWED" && action("approve")}
          {status?.canOperate && <>
            {state === "UNREGISTERED" && action("register")}
            {state === "REGISTERED" && action("verify")}
            {state === "APPROVED" && action("activate")}
            {state === "ACTIVE" && <>{action("collect")}{action("pause")}</>}
            {state === "PAUSED" && action("resume")}
            {state !== "UNREGISTERED" && state !== "REVOKED" && (confirm ?
              <><Alert status="warning">{t("revokeHint")}</Alert>{action("revoke")}<Button variant="secondary" onClick={() => setConfirm(false)}>{t("cancel")}</Button></> :
              <Button disabled={busy} variant="secondary" onClick={() => setConfirm(true)}>{t("disable")}</Button>)}
          </>}
        </div>
        {status?.canReplay && <div className={styles.stack}>
          <Typography.Title as="h3" level={3}>{t("rebuild")}</Typography.Title>
          <Typography.Text tone="muted">{t("rebuildHint")}</Typography.Text>
          {status.replay && <Typography.Text>{t(status.replay.state)} · {status.replay.completed}/{status.replay.selected} · {status.replay.id} {status.replay.digest}</Typography.Text>}
          {state === "ACTIVE" && <div className={styles.subscriptionControls}>
            {status.replay?.state === "RUNNING" ? <>{action("advanceReplay")}{action("cancelReplay")}</> : <>
              <FormField label={t("limit")}><Input aria-label={t("limit")} inputMode="numeric" disabled={busy} maxLength={4} value={limit} onChange={e => setLimit(e.target.value)} /></FormField>
              {action("startReplay")}
            </>}
          </div>}
        </div>}
        {status?.deliveries.map((item) => <div className={styles.subscriptionControls} key={item.id}>
          <Badge status={item.state === "DEAD" || item.state === "QUARANTINED" ? "danger" : item.receipt ? "success" : "warning"}>{t(item.state)}</Badge>
          <Typography.Text>{item.event.subject} · {item.event.data.outcome || item.event.data.result}</Typography.Text>
          <Typography.Text tone="muted">{t("attempts", { count: item.attempts })}</Typography.Text>
          {item.failure && <Typography.Text>{t(item.failure)}</Typography.Text>}
          {item.retryAt && <Typography.Text>{t("retryAt")} {format.dateTime(new Date(item.retryAt), { timeStyle: "medium" })}</Typography.Text>}
          {state === "ACTIVE" && item.state === "DEAD" && <>
            <Typography.Text>{t("deadDetail")} {item.id}</Typography.Text>
            {item.redrive && <Badge>{t(item.redrive)}</Badge>}
            {status.canOperate && !item.redrive && action("requestRedrive", item.id)}
            {item.canApproveRedrive && action("approveRedrive", item.id)}
            {item.canRedrive && action("redrive", item.id)}
          </>}
          {item.receipt && <Typography.Text>{t("receipt")} {item.receipt}</Typography.Text>}
          {status.canOperate && state === "ACTIVE" && item.state === "PENDING" && action("send", item.id)}
          {status.canOperate && item.state === "UNKNOWN" && action("reconcile", item.id)}
        </div>)}
        {status?.more && <Typography.Text>{t("more")}</Typography.Text>}
      </Card.Body>
    </Card>}
  </section>;
}
