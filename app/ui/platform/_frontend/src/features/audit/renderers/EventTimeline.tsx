"use client";

import { useEffect, useRef, useState } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { Alert, Badge, Button, Card, ContentPage, FormField, Input, Select, Table, TablePagination, useTableHistory, defaultTablePageSize, Typography, LoadingNotice } from "@ui/xiak";
import { siteCommand, type DeliveryRoute, type SiteCommand, type SiteStatus, exchange, timeline, subscriptionName, type Timeline, type Subscription, type Producer } from "../repositories/eventExchange";
import styles from "./AuditWorkspace.module.css";

type Props = { credential: string; tenantId: string; onBack: () => void };

const eventSlot = Symbol("audit events");
type TimelineWindow = { cursors: string[]; pageSize: number };

export function EventTimeline({ credential, tenantId, onBack }: Props) {
  const t = useTranslations("AuditService.events");
  const directory = useTranslations("AuditService.directory");
  const collection = useTranslations("Collection");
  const format = useFormatter();
  const expire = useExpireEffectiveCredential();
  const [page, setPage] = useState<Timeline>();
  const [producer, setProducer] = useState<Producer>("PAAS");
  const [status, setStatus] = useState<Subscription>();
  const [name, setName] = useState("default");
  const [names, setNames] = useState<string[]>([]);
  const [transport, setTransport] = useState("");
  const selected = status?.routes.find(route => route.id === transport);
  const available = !status?.route || status.routes.some(route => route.id === status.route?.id &&
    route.epoch === status.route.epoch && route.digest === status.route.digest && route.durable === status.route.durable);
  const eventOptions = status?.eventTypes.map(item => {
    const label = item.label as Parameters<typeof t>[0];
    return { value: item.type, label: t.has(label) ? t(label) : item.type };
  }) ?? [];
  const routeTitle = (route: DeliveryRoute) => `${route.id} · v${route.epoch} · ${t(route.durable ? "relayed" : "direct")}`;
  const [rate, setRate] = useState("20");
  const [limit, setLimit] = useState("25");
  const validName = subscriptionName.test(name);
  const validRate = /^[1-9]\d?$|^100$/.test(rate);
  const validLimit = /^[1-9]\d{0,2}$|^1000$/.test(limit);
  const [filter, setFilter] = useState("");
  const [prefix, setPrefix] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const visit = useTableHistory<TimelineWindow, Timeline["entries"]>(eventSlot, true, tenantId);
  const [attempt, setAttempt] = useState<TimelineWindow>(visit.position ?? { cursors: [], pageSize: defaultTablePageSize });
  const entries = page?.entries ?? (busy && visit.position === attempt ? visit.display : undefined);
  const [confirm, setConfirm] = useState(false);
  const active = useRef<symbol | undefined>(undefined);

  useEffect(() => {
    const id = Symbol();
    active.current = id;
    timeline(credential, tenantId, attempt.pageSize, attempt.cursors.at(-1)).then((data) => {
      if (active.current !== id) return;
      setPage(data);
      visit.remember(attempt, data.entries.map(({ requestId, action, outcome, result, resourceId, decisionId, operationId, occurredAt }) =>
        ({ requestId, action, outcome, result, resourceId, decisionId, operationId, occurredAt })));
    }, (err) => {
      if (active.current !== id) return;
      if (err instanceof HttpProblem && err.status === 401) expire(credential);
      visit.forget();
      setError(t("readError"));
    }).finally(() => { if (active.current === id) setBusy(false); });
    return () => { active.current = undefined; };
  }, [attempt, credential, tenantId, expire, t, visit]);

  function reload(cursors: string[] = [], pageSize = attempt.pageSize) {
    setConfirm(false);
    setStatus(undefined);
    setPage(undefined);
    setError("");
    setBusy(true);
    setAttempt({ cursors, pageSize });
  }

  function selectRoute(nextName: string, nextProducer: Producer = producer) {
    if (nextProducer !== producer) setNames([]);
    setName(nextName);
    setProducer(nextProducer);
    setStatus(undefined);
    setConfirm(false);
    setError("");
    setPrefix("");
    setFilter("");
    setTransport("");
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
        ...(command === "preview" ? { destination: "timeline.v1", eventType: filter, subjectPrefix: prefix || undefined, route: selected, ratePerSecond: Number(rate) } : {}),
        ...(command === "startReplay" ? { replayLimit: Number(limit) } : {}),
        ...(command === "advanceReplay" || command === "cancelReplay" ? { replayId: status?.replay?.id } : {})
      };
      const data = await exchange(credential, tenantId, producer, name, request);
      if (active.current !== id) return;
      setStatus(data);
      setNames(data.subscriptions);
      setTransport(data.route?.id ?? data.routes[0]?.id ?? "");
      setRate(String(data.ratePerSecond));
      setFilter(data.eventType ?? data.eventTypes[0]?.type ?? "");
      if (data.eventType) {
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
    (!available && !["status", "preview", "pause", "revoke", "reconcile", "cancelReplay"].includes(command)) ||
    (command === "preview" && (!validRate || !selected || !status?.eventTypes.some(item => item.type === filter))) || (command === "startReplay" && !validLimit)} variant="secondary" onClick={() => void run(command, deliveryId)}>{t(command)}</Button>;
  const state = status?.state;
  return <section className={styles.stack}>
    <ContentPage.Heading title={t("title")} scrollKey="audit-timeline" back={{ label: t("back"), onClick: onBack }} focus />
    <Card>
      <Card.Header className={styles.directoryHeader}>
        <Typography.Title as="h2" level={3}>{t("facts")}</Typography.Title>
        <div className={styles.queryActions}>
          <Button variant="secondary" disabled={busy} onClick={() => reload()}>{t("refresh")}</Button>
        </div>
      </Card.Header>
      <Card.Body className={styles.stack}>
        <Typography.Text tone="muted">{t("notice")}</Typography.Text>
        {error && <Alert status="danger" role="alert">{error}</Alert>}
        {!entries && busy && <LoadingNotice label={directory("loading")} />}
        <Table compact={["main", "detail", "detail", "value"]} empty={entries && !entries.length && t("empty")} aria-label={t("facts")} aria-busy={busy || undefined} className={styles.timelineTable} mobileLayout="grid">
          <Table.Head labels={[t("phase"), t("target"), t("reference"), t("time")]} />
          <tbody>{!entries ? busy && <Table.LoadingRows rows={3} columns={["status", "text", "text", "date"]}
            labels={[t("phase"), t("target"), t("reference"), t("time")]} /> : entries.map((e, i) => <Table.Row key={e.requestId + e.action + i}>
            <td data-label={t("phase")}><Badge status={e.outcome ? (e.outcome === "SUCCEEDED" ? "success" : "warning") : e.result === "DENIED" ? "danger" : e.result === "ACCEPTED" ? "info" : "success"}>
              {e.outcome ? t("run") + " · " + e.outcome : t(e.result === "DENIED" ? "denial" : e.result === "ACCEPTED" ? "created" : "ready")}
            </Badge></td>
            <td data-label={t("target")}>{e.resourceId || e.decisionId}</td><td data-label={t("reference")}>{e.operationId || e.requestId}</td>
            <td data-label={t("time")}>{format.dateTime(new Date(e.occurredAt), { dateStyle: "short", timeStyle: "medium" })}</td>
          </Table.Row>)}</tbody>
        </Table>
      </Card.Body>
      {(page || busy) && <Table.Footer>
        <TablePagination mode="cursor" pageSize={attempt.pageSize} disabled={busy} loading={!entries}
          labels={{ summary: collection("page", { page: attempt.cursors.length + 1 }), pageSize: collection("pageSize"), previous: collection("previous"), next: t("next") }}
          onPageSizeChange={(size) => reload([], size)}
          previous={attempt.cursors.length ? () => reload(attempt.cursors.slice(0, -1)) : undefined}
          next={page?.nextCursor ? () => reload([...attempt.cursors, page.nextCursor!]) : undefined} />
      </Table.Footer>}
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
        {status?.eventType && <Typography.Text>{status.eventType} · {status.subjectPrefix || t("all")} → {status.destination} · {status.route ? routeTitle(status.route) : t("routeWithdrawn")} · {t("rateSummary", { count: status.ratePerSecond })}</Typography.Text>}
        {!available && <Alert status="warning">{t("routeWithdrawn")}</Alert>}
        {status?.canOperate && (state === "VERIFIED" || state === "PREVIEWED") && <div className={styles.subscriptionControls}>
          <FormField label={t("phase")}><Select disabled={busy} aria-label={t("phase")} options={eventOptions} value={filter} onValueChange={setFilter} /></FormField>
          <FormField label={t("prefix")}><Input disabled={busy} aria-label={t("prefix")} maxLength={128} value={prefix} onChange={(e) => setPrefix(e.target.value)} /></FormField>
          <FormField label={t("transport")}><Select aria-label={t("transport")} disabled={busy} options={status.routes.map(route => ({ value: route.id, label: routeTitle(route) }))} value={selected?.id ?? ""} onValueChange={setTransport} /></FormField>
          <FormField label={t("rate")}><Input aria-label={t("rate")} inputMode="numeric" disabled={busy} maxLength={3} value={rate} onChange={e => setRate(e.target.value)} /></FormField>
          {action("preview")}
        </div>}
        <div className={styles.queryActions}>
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
    {page?.sitesEnabled && <FileSource key={tenantId} credential={credential} tenantId={tenantId} />}
  </section>;
}

function FileSource({ credential, tenantId }: Pick<Props, "credential" | "tenantId">) {
  const t = useTranslations("AuditService.events.site");
  const format = useFormatter();
  const expire = useExpireEffectiveCredential();
  const [name, setName] = useState("");
  const [data, setData] = useState<SiteStatus>();
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState(false);
  const session = useRef<symbol | undefined>(undefined);
  const [bound, setBound] = useState(credential);
  if (bound !== credential) {
    setBound(credential);
    setName("");
    setData(undefined);
    setConfirm(false);
    setError(false);
    setBusy(false);
  }
  useEffect(() => {
    session.current = Symbol();
    return () => { session.current = undefined; };
  }, [credential, tenantId]);
  async function run(cmd: SiteCommand) {
    if (busy || !subscriptionName.test(name)) return;
    const current = session.current;
    setBusy(true);
    setConfirm(false);
    setData(undefined);
    setError(false);
    try {
      const result = await siteCommand(credential, tenantId, name, cmd, data);
      if (current === session.current) setData(result);
    } catch (e) {
      if (current !== session.current) return;
      if (e instanceof HttpProblem && e.status === 401) expire(credential);
      setError(true);
    } finally {
      if (current === session.current) setBusy(false);
    }
  }
  return <Card>
    <Card.Header><Typography.Title as="h2" level={3}>{t("title")}</Typography.Title></Card.Header>
    <Card.Body className={styles.stack}>
      <Typography.Text tone="muted">{t("scope")}</Typography.Text>
      <div className={styles.subscriptionControls}>
        <FormField label={t("name")}><Input disabled={busy} aria-label={t("name")} value={name} maxLength={32} onChange={e => {
          setName(e.target.value); setData(undefined); setConfirm(false); setError(false);
        }} /></FormField>
        <Button disabled={busy || !subscriptionName.test(name)} onClick={() => void run("status")}>{t("status")}</Button>
        {data && <Button variant="secondary" onClick={() => void run("verify")}>{t("verify")}</Button>}
        {data?.canRequest && <Button variant="secondary" onClick={() => void run("request")}>{t("request")}</Button>}
        {data?.canApprove && <Button onClick={() => void run("approve")}>{t("approve")}</Button>}
        {data?.canRevoke && <Button variant="secondary" onClick={() => confirm ? void run("revoke") : setConfirm(true)}>{t(confirm ? "confirm" : "revoke")}</Button>}
        {confirm && <Button variant="secondary" onClick={() => setConfirm(false)}>{t("cancel")}</Button>}
      </div>
      {busy && <Card.Loading label={t("loading")} rows={2} />}
      {error && <Alert status="danger" role="alert">{t("error")}</Alert>}
      {data && <>
        <div className={styles.subscriptionControls} role="status">
          <Badge status={data.state === "ACTIVE" ? "success" : "warning"}>{t(data.state)}</Badge>
          <Badge status={data.coverage === "GAP" ? "danger" : data.coverage === "OBSERVING" ? "info" : "warning"}>{t(data.coverage)}</Badge>
          <Typography.Text>{t("position", { count: data.position })}</Typography.Text>
          {data.lastContact && <Typography.Text>{t("contact")} {format.dateTime(new Date(data.lastContact), { dateStyle: "short", timeStyle: "medium" })}</Typography.Text>}
        </div>
        <div className={styles.subscriptionControls}>
          <Typography.Text>{t("source")} {data.source}</Typography.Text>
          {data.certificateFingerprint && <Typography.Text>{t("fingerprint")} {data.certificateFingerprint}</Typography.Text>}
          {data.receipt && <Typography.Text>{t("head")} {data.receipt}</Typography.Text>}
        </div>
        {data.verified && <Typography.Text>{t("verified", { count: data.position })}</Typography.Text>}
        <Table compact={["main", "summary", "value", "detail"]} empty={!data.recent.length && t("noVisits")} aria-label={t("recent")} className={styles.timelineTable} mobileLayout="grid">
          <thead><Table.Row header>{(["seq", "when", "http", "id"] as const).map(k => <th key={k} scope="col">{t(k)}</th>)}</Table.Row></thead>
          <tbody>{data.recent.map(item => <Table.Row key={item.sequence}><td data-label={t("seq")}>{item.sequence}</td>
            <td data-label={t("when")}>{format.dateTime(new Date(item.occurredAt), { dateStyle: "short", timeStyle: "medium" })}</td>
            <td data-label={t("http")}>{item.method} · {item.status}</td><td data-label={t("id")}>{item.requestId}</td></Table.Row>)}</tbody>
        </Table>
      </>}
    </Card.Body>
  </Card>;
}
