"use client";

import { ConsoleLink as Link, replaceDirectoryQuery, useDirectoryQuery } from "../routes/ConsoleNavigation";
import { hrefInRegion } from "../domain/selection";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { ArrowRight, ChevronDown, FileSearch, FileText } from "lucide-react";
import { Table, TableToolbar, useTableHistory, EmptyState, Badge, Button, Card, ContentLayout, Statistic, Typography } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import type { ConsoleContentScene } from "../scenes/consoleScene";
import type { ExperienceLogs } from "../domain/experience";
import styles from "./LogServiceRenderer.module.css";

type LogEvent = ExperienceLogs["events"][number];
const levelStatus = { INFO: "info", WARN: "warning", ERROR: "danger" } as const;

function LogEvents({ events, empty }: { events: LogEvent[]; empty?: ReactNode }) {
  const t = useTranslations("LogService");
  const format = useFormatter();
  return <div aria-label={t("recent")} className={styles.events} role="region" tabIndex={0}>
    <div className={styles.eventHeading}><span>{t("time")}</span><span>{t("level")}</span><span>{t("message")}</span></div>
    {!events.length && (empty ?? <EmptyState compact title={t("noEvents")} />)}
    {events.map((event) => <details className={styles.event} key={event.id}>
      <summary aria-label={`${event.service} · ${event.level} · ${t("details")}`}>
        <time dateTime={event.timestamp}>{format.dateTime(new Date(event.timestamp), { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone: "UTC" })}</time>
        <span><Badge status={levelStatus[event.level]}>{event.level}</Badge></span>
        <div><strong>{event.service}</strong><p>{event.message}</p></div>
        <ChevronDown aria-hidden="true" />
      </summary>
      <Card.Facts layout="summary" className={styles.eventFields}><div><dt>{t("eventId")}</dt><dd>{event.id}</dd></div><div><dt>{t("trace")}</dt><dd>{event.traceId}</dd></div><div><dt>{t("topic")}</dt><dd>{event.topicId}</dd></div><div><dt>{t("time")}</dt><dd>{event.timestamp}</dd></div></Card.Facts>
    </details>)}
  </div>;
}

const logSlot = Symbol("log search");

function LogSearch({ data }: { data: ExperienceLogs }) {
  const t = useTranslations("LogService");
  const toolbarLabels = useTableToolbarLabels();
  const searchRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const requestedTopic = useDirectoryQuery()?.get("topic");
  // Never remember raw log text, trace searches, or a now-inaccessible topic.
  const visit = useTableHistory<{ topic: string; level: string }>(logSlot);
  const [localTopic, setLocalTopic] = useState(data.topics.some(item => item.id === visit.position?.topic) ? visit.position!.topic : "all");
  const topic = requestedTopic ?? localTopic;
  function setTopic(value: string) {
    setLocalTopic(value);
    if (requestedTopic) replaceDirectoryQuery({ topic: value === "all" ? null : value });
  }
  const [level, setLevel] = useState(visit.position?.level ?? "all");
  useLayoutEffect(() => visit.remember({ topic, level }), [level, topic, visit]);
  const words = query.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean);
  const events = data.events.filter((event) => (topic === "all" || event.topicId === topic) && (level === "all" || event.level === level) && words.every((word) => [event.message, event.service, event.traceId, event.id].join(" ").normalize("NFKC").toLowerCase().includes(word)));
  return <Card variant="plain">
    <TableToolbar searchRef={searchRef} labels={toolbarLabels} search={{ label: t("query"), placeholder: t("placeholder"), value: query, onChange: setQuery }} filters={[
      { id: "topic", label: t("topic"), value: topic, onChange: setTopic, options: [{ value: "all", label: t("allTopics") }, ...data.topics.map((item) => ({ value: item.id, label: item.name }))] },
      { id: "level", label: t("level"), value: level, onChange: setLevel, options: [{ value: "all", label: t("allLevels") }, ...Object.keys(levelStatus).map((item) => ({ value: item, label: item }))] }
    ]} status={t("count", { count: events.length })} />
    <LogEvents events={events} empty={!data.topics.length
      ? <EmptyState title={t("noTopics")} description={t("noTopicsHint")} icon={<FileText />} />
      : <EmptyState title={t("empty")} description={t("emptyHint")} icon={<FileSearch />} action={<Button onClick={() => { setQuery(""); setTopic("all"); setLevel("all"); searchRef.current?.focus(); }} variant="secondary">{t("reset")}</Button>} />} />
    <Card.Footer><span className={styles.resultCount}>{t("recentHint")}</span></Card.Footer>
  </Card>;
}

function LogTopics({ data, collection, regionId }: { data: ExperienceLogs; collection: boolean; regionId: string }) {
  const t = useTranslations("LogService");
  const format = useFormatter();
  return <Card variant="plain">
    <Card.Header><div><Typography.Text tone="muted">{t(collection ? "collectionHint" : "topicsHint")}</Typography.Text></div></Card.Header>
    <Table compact={collection ? ["main", "summary", "detail", "detail", "status"] : ["main", "detail", "detail", "summary", "status"]} aria-label={t(collection ? "collectionTitle" : "topicsTitle")} mobileLayout="stack"
      empty={!data.topics.length && <EmptyState title={t("noTopics")} description={regionId !== "all" ? t("noTopicsHint") : undefined} icon={<FileText />} />}><thead><Table.Row header><th scope="col">{t("topic")}</th><th scope="col">{t(collection ? "source" : "retention")}</th><th scope="col">{t(collection ? "path" : "stored")}</th><th scope="col">{t(collection ? "nodes" : "region")}</th><th scope="col">{t("status")}</th></Table.Row></thead>
        <tbody>{data.topics.map((topic) => <Table.Row key={topic.id}><td data-label={t("topic")}><Table.PrimaryAction asChild><Link href={hrefInRegion(`/console/logs/search/?topic=${encodeURIComponent(topic.id)}`, regionId)}>{topic.name}</Link></Table.PrimaryAction><small>{topic.id}</small></td><td data-label={t(collection ? "source" : "retention")}>{collection ? t(topic.source === "KUBERNETES" ? "kubernetes" : "host") : t("retentionDays", { count: topic.retentionDays })}</td><td data-label={t(collection ? "path" : "stored")}>{collection ? <code>{topic.path}</code> : `${format.number(topic.storageGiB)} GiB`}</td><td data-label={t(collection ? "nodes" : "region")}>{collection ? format.number(topic.nodeCount) : topic.regionId}</td><td data-label={t("status")}><Badge status={topic.state === "ACTIVE" ? "success" : "neutral"}>{t(topic.state === "ACTIVE" ? "active" : "paused")}</Badge></td></Table.Row>)}</tbody>
      </Table>
    <Card.Footer><Link className={styles.textLink} href={hrefInRegion("/console/logs/search/", regionId)}>{t("allLogs")}<ArrowRight aria-hidden="true" /></Link></Card.Footer>
  </Card>;
}

export function LogServiceRenderer({ scene, regionId = "all" }: { scene: Extract<ConsoleContentScene, { kind: "logs" }>; regionId?: string }) {
  const t = useTranslations("LogService");
  const format = useFormatter();
  if (!scene.data) return <EmptyState page title={t("unavailable")} description={t("unavailableHint")} icon={<FileText />} />;
  const topics = scene.data.topics.filter((topic) => regionId === "all" || topic.regionId === regionId);
  if (!topics.length && scene.view !== "search" && scene.view !== "topics" && scene.view !== "collection") return <EmptyState page title={t("noTopics")} description={regionId !== "all" ? t("noTopicsHint") : undefined} icon={<FileText />} />;
  const data = { topics, events: scene.data.events.filter((event) => topics.some((topic) => topic.id === event.topicId)) };
  const metrics = [
    { label: "topicCount", href: "/console/logs/topics/", value: format.number(data.topics.length) },
    { label: "storage", href: "/console/logs/topics/", value: `${format.number(data.topics.reduce((total, topic) => total + topic.storageGiB, 0), { maximumFractionDigits: 1 })} GiB` },
    { label: "indexed", href: "/console/logs/search/", value: format.number(data.events.length) },
    { label: "agents", href: "/console/logs/collection/", value: format.number(data.topics.reduce((total, topic) => total + topic.nodeCount, 0)) }
  ] as const;
  return <div className={styles.stack}>
    {scene.view === "search" ? <LogSearch data={data} key={regionId} /> : scene.view === "topics" || scene.view === "collection" ? <LogTopics collection={scene.view === "collection"} data={data} regionId={regionId} /> : <>
      <ContentLayout.Intro title={t("overviewTitle")} description={t("overviewHint")} actions={<>
        <Button asChild><Link href={hrefInRegion("/console/logs/search/", regionId)}>{t("openSearch")}<ArrowRight aria-hidden="true" /></Link></Button>
        <Button asChild variant="secondary"><Link href={hrefInRegion("/console/logs/topics/", regionId)}>{t("viewTopics")}</Link></Button>
      </>} />
      <Statistic.Group label={t("overviewTitle")}>{metrics.map((metric) => <Statistic key={metric.label} label={t(metric.label)} value={metric.value} link={<Link href={hrefInRegion(metric.href, regionId)} />} />)}</Statistic.Group>
      <Card variant="plain"><Card.Header><div><Typography.Title as="h2" level={3}>{t("recent")}</Typography.Title><Typography.Text tone="muted">{t("recentHint")}</Typography.Text></div><Link className={styles.textLink} href={hrefInRegion("/console/logs/search/", regionId)}>{t("allLogs")}<ArrowRight aria-hidden="true" /></Link></Card.Header><LogEvents events={data.events.slice(0, 4)} /></Card>
    </>}
  </div>;
}
