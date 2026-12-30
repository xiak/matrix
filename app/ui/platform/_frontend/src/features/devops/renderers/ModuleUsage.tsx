"use client";

import { useCallback, useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, ExpandableFilters, NativeSelect, PageHeader, Table, TableToolbar } from "@ui/xiak";
import { moduleUsage } from "../repositories/moduleUsage";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { useProjectRead } from "./useProjectRead";
import styles from "./ModuleUsage.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  projects: ResourceChoice[]; backLabel: string; onBack(): void; onExpired(): void;
};
type Pages = Awaited<ReturnType<typeof moduleUsage>>;
type Item = Pages[number]["items"][number];
type Linked = NonNullable<Item["inventory"]>["modules"][number];
const actual = (m: Linked) => m.local ? undefined : m.replacement ?? m;
const describe = (p: ResourceChoice) => p.name === p.id ? p.id : p.name + " · " + p.id;
const coordinate = (m: Pick<Linked, "path" | "version">) => m.path + "@" + m.version;
const utc = (s: string) => <time dateTime={s}>{s.slice(0, 10)} {s.slice(11, 19)} UTC</time>;

export default function ModuleUsage({ routes, tenant, credential, project, projects, backLabel, onBack, onExpired }: Props) {
  const t = useTranslations("ModuleUsage");
  const collection = useTranslations("Collection");
  const [compare, setCompare] = useState("");
  const [cursors, setCursors] = useState(() => new Map<string, string | undefined>());
  const [revision, reload] = useState(0);
  const [verify, setVerify] = useState(false);
  const [keepVersionFilter, setKeepVersionFilter] = useState(false);
  const [path, choose] = useState("");
  const [version, select] = useState("");
  const second = projects.find(p => p.id === compare && p.id !== project.id);
  const other = second?.id;
  const read = useCallback((signal: AbortSignal) => moduleUsage(routes, tenant, credential,
    [project.id, ...(other ? [other] : [])].map(id => ({ project: id, after: cursors.get(id) })), verify, signal),
  [routes, tenant, credential, project.id, other, cursors, verify]);
  const result = useProjectRead(read, onExpired, response => {
    setKeepVersionFilter(false);
    if (response.error) { choose(""); select(""); }
  }, 0, revision);
  const pages = result?.data;
  const all = useMemo(() => pages?.flatMap(p => p.items) ?? [], [pages]);
  const modules = useMemo(() => all.flatMap(row => row.inventory?.modules ?? []), [all]);
  const paths = useMemo(() => {
    const used = new Set<string>(), requested = new Set<string>();
    for (const m of modules) {
      const linked = actual(m);
      if (linked) used.add(linked.path);
      requested.add(m.path);
    }
    return [...Array.from(used).sort(), ...Array.from(requested).filter(p => !used.has(p)).sort()];
  }, [modules]);
  const current = paths.includes(path) ? path : paths[0] ?? "";
  const versions = Array.from(new Set(modules.map(actual).flatMap(m => m?.path === current ? [m.version] : []))).sort();
  const selected = versions.includes(version) ? version : "";
  function refresh(check: boolean) {
    setKeepVersionFilter(versions.length > 0);
    if (result?.error) setCursors(new Map());
    setVerify(check);
    reload(n => n + 1);
  }
  function turn(id: string, after?: string) {
    setVerify(false);
    setCursors(new Map(cursors).set(id, after));
  }
  return <section className={styles.workspace} data-module-usage={project.id} aria-label={t("title")}>
    <PageHeader title={t("title")} context={project.name} scrollKey="module-usage" focus
      filters={(versions.length > 0 || keepVersionFilter) && <ExpandableFilters label={collection("filters")} filter={{
        id: "module-version", label: t("version"), value: selected, defaultValue: "", onChange: select, disabled: !result,
        options: [{ value: "", label: t("all") }, ...versions.map(value => ({ value, label: value }))]
      }} />}
      back={{ label: backLabel, onClick: onBack }}
      refresh={{ action: "refresh-usage", label: t("refresh"), refreshing: !result, onClick: () => refresh(false) }} />
    {(projects.length > 1 || result?.data) && <TableToolbar variant="plain" controls={<>
      {projects.length > 1 && <label>{t("compare")}
        <NativeSelect name="compare-project" value={other ?? ""} onChange={e => {
          setCompare(e.currentTarget.value); setCursors(new Map()); setVerify(false);
        }}>
          <option value="">{t("single")}</option>
          {projects.filter(p => p.id !== project.id).map(p => <option key={p.id} value={p.id}>{describe(p)}</option>)}
        </NativeSelect>
      </label>}
      {result?.data &&
        <label>{t("module")}
          <NativeSelect name="go-module" title={current || undefined} disabled={!current} value={current} onChange={e => {
            choose(e.currentTarget.value); select("");
          }}>
            {!current && <option value="">{t("empty")}</option>}
            {paths.map(p => <option key={p} value={p}>{p}</option>)}
          </NativeSelect>
        </label>}
    </>} tools={result?.data && all.some(row => row.target) && <Button data-action="verify-module-usage" onClick={() => refresh(true)}>
      {t(verify ? "recheck" : "check")}</Button>} />}
    {!result ? <Card.Loading label={t(verify ? "checking" : "loading")} /> :
      result.error ? <Alert status="warning"><span role="alert">{t(result.error === "missing" ? "denied" : result.error)}</span></Alert> :
        <UsageResults pages={result.data} path={current} version={selected} verified={verify} turn={turn}
          projects={projects} cursors={cursors} />}
  </section>;
}

function UsageResults({ pages, path, version, verified, projects, cursors, turn }: {
  pages: Pages; path: string; version: string; verified: boolean; projects: ResourceChoice[];
  cursors: Map<string, string | undefined>; turn(project: string, after?: string): void;
}) {
  const t = useTranslations("ModuleUsage");
  const groups = pages.map(page => {
    const rows = page.items.map(item => {
      const links = (item.inventory?.modules ?? []).filter(m => m.path === path || m.replacement?.path === path);
      const included = links.some(m => {
        const found = actual(m);
        return found?.path === path && (!version || found.version === version);
      });
      return { item, links, included };
    });
    return { page, rows };
  });
  const confirmed = groups.filter(g => g.rows.some(row => row.included));
  const running = confirmed.filter(g => g.rows.some(row => row.included && row.item.observation.status === "matched"));
  const unknown = groups.flatMap(g => g.rows).filter(row => !row.item.inventory || row.links.some(m => m.local)).length;
  return <div className={styles.results} data-usage-results={verified ? "checked" : "ready"}>
    <div className={styles.copy} role="status">
      {path && <strong><bdi>{path}{version && "@" + version}</bdi></strong>}
      <span data-build-projects={confirmed.length}>{t("built", { count: confirmed.length })}</span>
      {verified && <span data-running-projects={running.length}>{t("running", { count: running.length })}</span>}
      {unknown > 0 && <span>{t("incomplete", { count: unknown })}</span>}
    </div>
    <p>{t("scope")}</p>
    {groups.map(({ page, rows }) => {
      const id = page.projectId;
      const name = describe(projects.find(p => p.id === id) ?? { id, name: id });
      return <section key={id} data-usage-project={id} aria-label={name}>
        <div className={styles.line}>
          <h2><bdi>{name}</bdi></h2>
          <span>{t("sample", { count: rows.length })} · {utc(page.observedAt)}</span>
          {cursors.get(id) && <Button data-action="latest-usage" size="small" variant="secondary" onClick={() => turn(id)}>{t("latest")}</Button>}
          {page.nextAfter && <Button data-action="older-usage" size="small" variant="secondary"
            onClick={() => turn(id, page.nextAfter)}>{t("older")}</Button>}
        </div>
        {!rows.length && <p>{t("noArtifacts")}</p>}
        {rows.map(({ item, links, included }) => <Evidence key={item.artifactId} item={item} links={links} included={included} />)}
      </section>;
    })}
  </div>;
}

function Evidence({ item, links, included }: { item: Item; links: Linked[]; included: boolean }) {
  const t = useTranslations("ModuleUsage");
  const { target, observation, inventory } = item;
  return <details className={styles.evidence} data-module-artifact={item.artifactId} data-included={included}>
    <summary>
      <span><strong><bdi>{item.pipelineId}</bdi></strong><small>{utc(item.recordedAt)}</small></span>
      <span>{!inventory ? t("missingInventory") : !links.length ? t("notListed") :
        links.map(m => <span key={m.path}>{m.local ? t("local") : coordinate(m.replacement ?? m)}
          {(m.local || m.replacement) && <small>{t("requested")} {coordinate(m)}</small>}</span>)}
        {included && <small>{t("included")}</small>}</span>
      <span data-module-target={observation.status}>
        <Badge status={observation.status === "matched" ? "success" : "neutral"}>{t(observation.status === "denied" ? "targetDenied" : observation.status === "unavailable" ? "targetUnavailable" : observation.status)}</Badge>
        {target && <small>{target.deploymentId} · {target.component}</small>}
      </span>
    </summary>
    <dl>
      {target && <><dt>{t("target")}</dt><dd>{target.applicationId} / {target.deploymentId} / {target.component}</dd></>}
      {"at" in observation && <><dt>{t("observation")}</dt><dd>{utc(observation.at)} · {t("generation", { count: observation.generation })}</dd>
        {observation.digest && <><dt>{t("observedDigest")}</dt><dd><Table.Identifier value={observation.digest} /></dd></>}</>}
      <dt>{t("digest")}</dt><dd><Table.Identifier value={item.manifestDigest} /></dd>
      <dt>{t("artifact")}</dt><dd><Table.Identifier value={item.artifactId} /></dd>
      {inventory && <><dt>{t("binary")}</dt><dd><Table.Identifier value={inventory.binaryDigest} /></dd>
        <dt>{t("main")}</dt><dd>{inventory.module} · {inventory.goVersion}</dd></>}
      <dt>{t("commit")}</dt><dd><Table.Identifier value={item.mergeCommit} /></dd>
      <dt>{t("run")}</dt><dd><Table.Identifier value={item.runId} /></dd>
    </dl>
  </details>;
}
