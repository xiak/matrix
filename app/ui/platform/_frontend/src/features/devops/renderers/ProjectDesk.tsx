"use client";

import { useMemo, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, Check, Minus } from "lucide-react";
import { Alert, Badge, Button, PageHeader, Spinner } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import { projectActions, projectWorkspace, setupClient, type ResourceChoice } from "../repositories/provisioning";
import { repositoryBindingsClient } from "../repositories/repositoryBindings";
import { registrationClient } from "../repositories/registration";
import { requirementsClient } from "../repositories/requirements";
import type { ProjectPage, Destination } from "./devOpsMenu";
import { GitLabAccessPage } from "./GitLabAccess";
import { useProjectRead, type ProjectReadResult } from "./useProjectRead";
import styles from "./ProjectDesk.module.css";

type Props = {
  page: Destination; routes: DeliveryRoutes; project: ResourceChoice; credential: string; tenant: string; subjectId?: string;
  salesClosed: boolean; hosting: boolean; matrixLogin?: string; backLabel: string; onBack(): void; onExpired(): void;
  open(page: ProjectPage): void;
};
type PanelProps = Props & { revision: number };

function Read<T>({ result, children }: { result?: ProjectReadResult<T>; children(data: T): ReactNode }) {
  const t = useTranslations("ProjectWorkspace");
  if (!result) return <div role="status"><Spinner /> {t("reading")}</div>;
  if (result.error) return <Alert status="warning">{t(result.error)}</Alert>;
  return children(result.data);
}

export default function ProjectDesk(props: Props) {
  const { page, project, onBack, backLabel } = props;
  const t = useTranslations("ProjectWorkspace");
  const [revision, refresh] = useState(0);
  const panel = { ...props, revision };
  return <section className={styles.desk} data-project-page={page} aria-label={t(`pages.${page}`)}>
    <PageHeader focus title={t(`pages.${page}`)} context={project.name} scrollKey={page}
      back={{ label: backLabel, onClick: onBack }}
      refresh={{ action: "refresh-page", label: t("refresh"), onClick: () => refresh(n => n + 1) }} />
    {page === "knowledge" ? <Knowledge {...panel} key={revision} /> :
      page === "connections" || page === "executors" ? <Sources {...panel} key={revision} /> :
      page === "applications" ? props.hosting ? <Applications {...panel} /> : <Alert status="warning">{t("noHosting")}</Alert> :
      <Responsibilities {...panel} />}
  </section>;
}

const paths = [
  ["product", "requirements", ["RequirementRead", "RequirementEdit", "RequirementReview", "RequirementAccept"]],
  ["testing", "test-management", ["IntegrationTest"]],
  ["release", "compose", ["ReleaseEdit", "ReleaseActivate", "ReleaseStart", "ReleaseReview", "ReleaseExecute", "ReleaseRollback"]],
  ["distribution", "software-releases", ["DistributionRead"]],
  ["response", "risk-register", ["RiskRead", "RiskHandle", "RiskReview"]]
] as const;

function Responsibilities({ routes, tenant, credential, project, subjectId, revision, page, open, onExpired }: PanelProps) {
  const t = useTranslations("ProjectWorkspace");
  const load = useMemo(() => (signal: AbortSignal) => projectWorkspace(routes, tenant, credential, subjectId, project.id, signal),
    [routes, tenant, credential, subjectId, project.id]);
  const result = useProjectRead(load, onExpired, undefined, 0, revision);
  const access = page === "project-access";
  return <Read result={result}>{grants => <>
    <div className={styles.scope}><bdi>{subjectId}</bdi><span>{t("scope")}</span></div>
    {!access && <nav className={styles.shortcuts}>
      {(["my-tasks", "project-progress", "project-access"] as const).map(id =>
        <Button key={id} variant="secondary" size="small" onClick={() => open(id)}>{t(`pages.${id}`)}</Button>)}
    </nav>}
    {!access && grants.size === 0 && <p>{t("reader")}</p>}
    <ul>{paths.map(([id, dest, actions]) => {
      const allowed = actions.filter(key => grants.has(projectActions[key]));
      if (!access && !allowed.length) return null;
      return <li data-duty={id} key={id}>
        <div className={styles.row}><strong>{t(`duties.${id}`)}</strong>
          {!access && <Button size="small" variant="ghost" onClick={() => open(dest)}>{t(`pages.${dest}`)}<ArrowRight aria-hidden /></Button>}
        </div>
        <div className={styles.scope}>{(access ? actions : allowed).map(key => {
          const ok = grants.has(projectActions[key]);
          const Icon = ok ? Check : Minus;
          return <span key={key} data-granted={ok}><Icon size={14} aria-label={t(ok ? "allowed" : "ungranted")} />{t(`permissions.${key}`)}</span>;
        })}</div>
      </li>;
    })}</ul>
  </>}</Read>;
}

function Paging({ pages, next, browse }: { pages: string[]; next?: string; browse(keys: string[]): void }) {
  const t = useTranslations("ProjectWorkspace");
  return !pages.length && !next ? null : <div className={styles.shortcuts}>
    <Button variant="secondary" size="small" disabled={!pages.length} onClick={() => browse(pages.slice(0,-1))}>{t("previous")}</Button>
    <span>{t("page", { page: pages.length + 1 })}</span>
    <Button variant="secondary" size="small" disabled={!next} onClick={() => next && browse([...pages, next])}>{t("next")}</Button>
  </div>;
}

function Knowledge({ routes, tenant, project, credential, onExpired, open }: PanelProps) {
  const t = useTranslations("ProjectWorkspace");
  const [pages, browse] = useState<string[]>([]);
  const [selected, choose] = useState<string>();
  const client = useMemo(() => requirementsClient(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const after = pages.at(-1);
  const list = useMemo(() => (signal: AbortSignal) => client.list(after, undefined, signal), [client, after]);
  const result = useProjectRead(list, onExpired);
  const row = result?.data?.items.find(i => i.id === selected);
  const read = useMemo(() => row && ((signal: AbortSignal) => client.get(row.id, row.version, signal)), [row, client]);
  const item = useProjectRead(read, onExpired);
  if (item?.error) return <Alert status="warning">{t(item.error)}</Alert>;
  return <Read result={result}>{entries => <>
    <div className={styles.row}><span>{t("versioned")}</span>
      <Button variant="secondary" size="small" onClick={() => open("requirements")}>{t("pages.requirements")}</Button></div>
    {!entries.items.length && <p>{t("noDesigns")}</p>}
    <ul>{entries.items.map(i => <li key={i.id}>
      <div className={styles.row}>
        <Button variant="ghost" aria-expanded={i === row} onClick={() => choose(i === row ? undefined : i.id)}>{i.title}</Button>
        <span>{i.release} · v{i.version}</span>
      </div>
      {i === row && <Read result={item}>{doc => <dl>
        <dt>{t("design")}</dt><dd>{doc.design}</dd>
        <dt>{t("criteria")}</dt><dd>{doc.criteria}</dd>
        <dt>{t("risk")}</dt><dd>{doc.risk}</dd>
      </dl>}</Read>}
    </li>)}</ul>
    <Paging pages={pages} next={entries.nextAfter} browse={keys => { choose(undefined); browse(keys); }} />
  </>}</Read>;
}

function Sources(props: PanelProps) {
  const { routes, tenant, credential, project, matrixLogin, onExpired, salesClosed, open, page } = props;
  const t = useTranslations("ProjectWorkspace");
  const [pages, browse] = useState<string[]>([]);
  const [selected, select] = useState<string>();
  const [denied, deny] = useState(false);
  const after = pages.at(-1);
  const client = useMemo(() => repositoryBindingsClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const load = useMemo(() => denied ? undefined : (signal: AbortSignal) => client.sources(after, signal), [client, after, denied]);
  const result = useProjectRead(load, onExpired);
  const pool = page === "executors";
  const source = result?.data?.items.find(item => item.id === selected);
  const query = useMemo(() => pool && source ? (signal: AbortSignal) =>
    setupClient(tenant, credential, signal, routes).pool(source.id) : undefined, [pool, source, tenant, credential, routes]);
  const members = useProjectRead(query, onExpired);
  if (denied || members?.error === "denied") return <Alert status="warning">{t("denied")}</Alert>;
  if (!salesClosed && !pool && source?.provider === "GITLAB") return <GitLabAccessPage client={client} source={source.id}
    project={project.id} matrixLogin={matrixLogin} progress={{ items: [{ id: "source", label: source.name }], current: 0 }}
    onBack={() => select(undefined)} onDenied={() => deny(true)} onExpired={onExpired} />;
  return <Read result={result}>{entries => <>
    <div className={styles.row}><span>{t(pool ? "poolHint" : "sourcesHint")}</span>
      <Button variant="secondary" size="small" onClick={() => open("project-repositories")}>{t("pages.project-repositories")}</Button></div>
    {!entries.items.length && <p>{t("noSources")}</p>}
    <ul>{entries.items.map(item => <li key={item.id}>
      <div className={styles.row}>
        <div className={styles.scope}><strong>{item.name}</strong><bdi>{item.id}</bdi>
          <Badge status="neutral">{item.provider === "GITLAB" ? "GitLab" : "Git"}</Badge>{item.personal && t("personal")}</div>
        {(pool || item.provider === "GITLAB" && !salesClosed) && <Button size="small" variant="ghost"
          aria-expanded={item === source} onClick={() => select(item === source ? undefined : item.id)}>
          {t(pool ? "members" : "authorize")}</Button>}
      </div>
      {item === source && pool && <Read result={members}>{slots => slots.length ? <ul>
        {slots.map(slot => <li key={slot.profile.id}>
          <div className={styles.scope}><strong>{slot.profile.id}</strong>
            <Badge status={slot.online ? "success" : "neutral"}>{t(slot.online ? "online" : "offline")}</Badge>
            <bdi>{slot.profile.binding.repositoryPath}</bdi><bdi>{slot.assignment?.pipelineId ?? t("unassigned")}</bdi>
            <time dateTime={slot.lastSeen}>{slot.lastSeen}</time>
          </div>
        </li>)}
      </ul> : <p>{t("noMembers")}</p>}</Read>}
    </li>)}</ul>
    <Paging pages={pages} next={entries.nextAfter} browse={keys => { select(undefined); browse(keys); }} />
  </>}</Read>;
}

function Applications({ routes, credential, tenant, onExpired, revision }: PanelProps) {
  const t = useTranslations("ProjectWorkspace");
  const load = useMemo(() => (signal: AbortSignal) => registrationClient(tenant, credential, signal, routes).targets(),
    [routes, tenant, credential]);
  const result = useProjectRead(load, onExpired, undefined, 0, revision);
  return <Read result={result}>{targets => {
    const apps = new Map<string, typeof targets>();
    for (const target of targets) {
      const rows = apps.get(target.applicationId);
      if (rows) rows.push(target);
      else apps.set(target.applicationId, [target]);
    }
    return <>
      <p>{t("hostingScope")}</p>
      {!apps.size && <p>{t("noApps")}</p>}
      {[...apps].map(([id, rows]) => <details key={id}>
        <summary>{id} · {t("targets", { count: rows.length })}</summary>
        <ul>{rows.map(row => <li key={JSON.stringify([row.deploymentId, row.component])}>
          <div className={styles.scope}><strong>{row.component}</strong><bdi>{row.deploymentId}</bdi>
            <span>{t("versions", { generation: row.generation, version: row.resourceVersion })}</span></div>
        </li>)}</ul>
      </details>)}
    </>;
  }}</Read>;
}
