"use client";

import { useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, Check, Minus } from "lucide-react";
import { Alert, Badge, Button, PageHeader, Spinner, Table } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import { projectActions, projectWorkspace, setupClient, type ResourceChoice } from "../repositories/provisioning";
import { repositoryBindingsClient } from "../repositories/repositoryBindings";
import { registrationClient } from "../repositories/registration";
import { developmentTasks, type Task } from "../repositories/developmentTasks";
import DevelopmentTasks, { Participant, participantNames, Verdict, type DeskTask } from "./DevelopmentTasks";
import { GitLabLink } from "./GitLabLink";
import { requirementsClient } from "../repositories/requirements";
import type { ProjectPage, Destination } from "./devOpsMenu";
import { GitLabConnection } from "./RepositoryPicker";
import { GitLabAccessPage } from "./GitLabAccess";
import { useProjectRead, type ProjectReadResult } from "./useProjectRead";
import styles from "./ProjectDesk.module.css";

type Props = {
  page: Destination; routes: DeliveryRoutes; project: ResourceChoice; credential: string; tenant: string; subjectId?: string;
  salesClosed: boolean; hosting: boolean; matrixLogin?: string; backLabel: string; onBack(): void; onExpired(): void;
  open(page: ProjectPage): void;
  openDelivery?(): void;
  resumeConnection?: { id: string; pages: string[] };
  openRepositories?(id: string, pages: string[]): void;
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
  const [selected, select] = useState<DeskTask>();
  const restore = useRef<string>(undefined);
  if (page === "project-desk" && selected) {
    return <DevelopmentTasks {...props} resumeTask={selected.row.id} fromDesk={selected} backLabel={t("returnDesk")}
      onBack={() => { restore.current = selected.row.id; select(undefined); refresh(n => n + 1); }} />;
  }
  const header = <PageHeader focus title={t(`pages.${page}`)} context={project.name} scrollKey={page}
    back={{ label: backLabel, onClick: onBack }}
    refresh={{ action: "refresh-page", label: t("refresh"), onClick: () => refresh(n => n + 1) }} />;
  const sources = page === "connections" || page === "executors";
  return <section className={styles.desk} data-project-page={page} aria-label={t(`pages.${page}`)}>
    {!sources && header}
    {page === "knowledge" ? <Knowledge {...panel} key={revision} /> :
      page === "connections" ? <Connections {...panel} header={header} key={revision} /> :
      page === "executors" ? <Executors {...panel} header={header} key={revision} /> :
      page === "applications" ? props.hosting ? <Applications {...panel} /> : <Alert status="warning">{t("noHosting")}</Alert> :
      <Responsibilities {...panel} select={select} restore={restore} />}
  </section>;
}

const paths = [
  ["product", "requirements", ["RequirementRead", "RequirementEdit", "RequirementReview", "RequirementAccept"]],
  ["testing", "test-management", ["IntegrationTest"]],
  ["release", "compose", ["ReleaseEdit", "ReleaseActivate", "ReleaseStart", "ReleaseReview", "ReleaseExecute", "ReleaseRollback"]],
  ["distribution", "software-releases", ["DistributionRead"]],
  ["response", "risk-register", ["RiskRead", "RiskHandle", "RiskReview"]]
] as const;

type OverviewProps = PanelProps & { select(target: DeskTask): void; restore: { current?: string } };

function Responsibilities(props: OverviewProps) {
  const { routes, tenant, credential, project, subjectId, revision, page, open, onExpired, openDelivery } = props;
  const t = useTranslations("ProjectWorkspace");
  const load = useMemo(() => (signal: AbortSignal) => projectWorkspace(routes, tenant, credential, subjectId, project.id, signal),
    [routes, tenant, credential, subjectId, project.id]);
  const result = useProjectRead(load, onExpired, undefined, 0, revision);
  return <Read result={result}>{grants => {
    if (page === "project-access") return <>
      <div className={styles.scope}><bdi>{subjectId}</bdi><span>{t("scope")}</span></div>
      <ul>{paths.map(([id, , actions]) => <li data-duty={id} key={id}>
        <div className={styles.row}><strong>{t(`duties.${id}`)}</strong></div>
        <div className={styles.scope}>{actions.map(key => {
          const ok = grants.has(projectActions[key]);
          const Icon = ok ? Check : Minus;
          return <span key={key} data-granted={ok}><Icon size={14} aria-label={t(ok ? "allowed" : "ungranted")} />{t(`permissions.${key}`)}</span>;
        })}</div>
      </li>)}</ul>
    </>;
    const requirements = grants.has(projectActions.RequirementRead);
    return <>
      {requirements && <ProjectWork {...props} review={grants.has(projectActions.RequirementReview)} />}
      {requirements && <section className={styles.requirements} data-duty="product">
        <Knowledge {...props} compact />
      </section>}
      {!grants.size && <p>{t("reader")}</p>}
      <nav className={styles.shortcuts} aria-label={t("moreWork")}>
        {paths.map(([id, dest, actions]) => {
          if (id === "testing" || id === "product" ||
            !actions.some(key => grants.has(projectActions[key]) && (key !== "ReleaseStart" || grants.has(projectActions.ReleaseEdit)))) return null;
          return <span key={id} data-duty={id}><Button size="small" variant="secondary" onClick={() => open(dest)}>{t(`pages.${dest}`)}<ArrowRight aria-hidden /></Button></span>;
        })}
        {openDelivery && <Button variant="ghost" size="small" data-action="delivery-workspace" onClick={openDelivery}>{t("deliveryWorkspace")}</Button>}
        <Button variant="ghost" size="small" onClick={() => open("project-access")}>{t("pages.project-access")}</Button>
      </nav>
    </>;
  }}</Read>;
}

function ProjectWork({ routes, tenant, project, credential, subjectId, revision, onExpired, open, select, restore, review }: OverviewProps & { review: boolean }) {
  const t = useTranslations("ProjectWorkspace");
  const task = useTranslations("DevelopmentTasks");
  const c = useTranslations("Collection");
  const load = useMemo(() => async (signal: AbortSignal) => {
    const api = developmentTasks(tenant, project.id, subjectId, credential, routes);
    const { work, pendingTests, ...scope } = await api.overview(signal);
    const items = work?.items ?? [];
    const ids = items.filter(row => row.mergeRequest).map(row => row.id);
    const states = await api.workflowStates(signal, { ...scope, items }, ids);
    const priority = (row: Task) => states.get(row.id)?.attention ? 0 : 1;
    return { work, pendingTests, states, rows: items.slice().sort((a, b) => priority(a) - priority(b)) };
  }, [routes, project.id, subjectId, tenant, credential]);
  const result = useProjectRead(load, onExpired, undefined, 0, revision);
  const columns = Table.columns({
    name: { label: task("task"), shape: "identity", compact: "main" },
    owner: { label: task("owner"), shape: "text" },
    mr: { label: task("mr"), shape: "text", compact: "summary" },
    status: { label: task("state"), shape: "status", compact: "status" }
  });
  return <Read result={result}>{({ work, pendingTests, states, rows }) => {
    if (!work) return null;
    const queue = review && pendingTests !== undefined;
    const names = participantNames(task, work, subjectId);
    const target = work.canPlan ? "project-progress" : "my-tasks";
    const title = t(work.canPlan ? "assignedWork" : "ownedWork");
    const active = work.todo + work.developing + work.inReview;
    return <>
      {queue && <div className={styles.row} data-duty="testing">
        <strong>{t("myTests", { count: pendingTests })}</strong>
        <Button size="small" variant="secondary" onClick={() => open("test-management")}>{t("pages.test-management")}<ArrowRight aria-hidden /></Button>
      </div>}
      {(!queue || active + work.merged > 0 || work.canPlan) && <section className={styles.work} data-overview={target}>
        <div className={styles.row}><strong>{title}</strong>
          <Button size="small" variant="secondary" data-action="open-work" onClick={() => open(target)}>{t(`pages.${target}`)}<ArrowRight aria-hidden /></Button>
        </div>
        <dl className={styles.counts}>
          {(["todo", "developing", "inReview", "merged", "passed"] as const).map(key =>
            <div key={key} data-count={key}><dt>{t(`work.${key}`)}</dt><dd>{work[key]}</dd></div>)}
        </dl>
        {active > rows.length && <p>{t("latestWork", { count: rows.length, total: active })}</p>}
        {rows.length > 0 ? <Table data-directory variant="directory" mobileLayout="grid" compact={columns.compact} aria-label={title}>
          {columns.head}
          <tbody>{rows.map(row => {
            const value = states.get(row.id);
            const visit = () => select({ row, instance: value?.instanceId });
            return <Table.Row key={row.id} data-work-task={row.id} className={styles.taskRow}
              detailLabel={c("rowDetails", { name: row.title })}
              onClick={event => { if (!(event.target as Element).closest("a, button, details") && window.getSelection()?.isCollapsed !== false) visit(); }}>
              <td {...columns.cell("name")}>
                <Table.PrimaryAction ref={button => {
                  if (button && restore.current === row.id) { restore.current = undefined; button.focus({ preventScroll: true }); }
                }} onClick={visit}>{row.title}</Table.PrimaryAction>
                {row.requirementTitle && <span className={styles.parent}>{row.requirementTitle}</span>}
              </td>
              <td {...columns.cell("owner")}><Participant id={row.ownerId} label={task("owner")} names={names} /></td>
              <td {...columns.cell("mr")}>{row.mergeRequest ? <span className={styles.review}>
                <GitLabLink site={work.gitLab} binding={row.bindingId} target={{ kind: "mr", iid: row.mergeRequest }}>!{row.mergeRequest}</GitLabLink>
                <Verdict value={value} unknown={!value} inspect={(node, instance) => select({ row, node, instance })} />
              </span> : "—"}</td>
              <td {...columns.cell("status")}><Badge status="neutral">{task(row.state)}</Badge></td>
            </Table.Row>;
          })}</tbody>
        </Table> : <p>{t("noOpenWork")}</p>}
      </section>}
    </>;
  }}</Read>;
}

function Paging({ pages, next, browse }: { pages: string[]; next?: string; browse(keys: string[]): void }) {
  const t = useTranslations("ProjectWorkspace");
  return !pages.length && !next ? null : <div className={styles.shortcuts}>
    <Button variant="secondary" size="small" disabled={!pages.length} onClick={() => browse(pages.slice(0,-1))}>{t("previous")}</Button>
    <span>{t("page", { page: pages.length + 1 })}</span>
    <Button variant="secondary" size="small" disabled={!next} onClick={() => next && browse([...pages, next])}>{t("next")}</Button>
  </div>;
}

function Knowledge({ routes, tenant, project, credential, onExpired, open, compact }: PanelProps & { compact?: boolean }) {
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
    <div className={styles.row}>{compact ? <strong>{t("duties.product")}</strong> : <span>{t("versioned")}</span>}
      <Button variant="secondary" size="small" onClick={() => open("requirements")}>{t("pages.requirements")}</Button></div>
    {!entries.items.length && <p>{t("noDesigns")}</p>}
    <ul>{(compact ? entries.items.slice(0, 3) : entries.items).map(i => <li key={i.id}>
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
    {!compact && <Paging pages={pages} next={entries.nextAfter} browse={keys => { choose(undefined); browse(keys); }} />}
  </>}</Read>;
}

function Connections({ header, ...props }: PanelProps & { header: ReactNode }) {
  const { routes, tenant, credential, project, matrixLogin, onExpired, salesClosed, open, resumeConnection, openRepositories, revision } = props;
  const t = useTranslations("ProjectWorkspace");
  const [pages, browse] = useState<string[]>(() => revision ? [] : resumeConnection?.pages ?? []);
  const restore = useRef(revision ? undefined : resumeConnection?.id);
  const [selected, select] = useState<string>();
  const [denied, deny] = useState(false);
  const after = pages.at(-1);
  const client = useMemo(() => repositoryBindingsClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const load = useMemo(() => denied ? undefined : (signal: AbortSignal) => client.connections(after, signal), [client, after, denied]);
  const result = useProjectRead(load, onExpired);
  const [connecting, connect] = useState(false);
  const repo = useTranslations("ProjectRepositories");
  const source = result?.data?.items.find(item => item.id === selected)?.source;
  const columns = Table.columns({
    name: { label: repo("connection"), shape: "identity", compact: "main" },
    access: { label: t("discoveryAccess"), shape: "text" },
    usage: { label: t("visibleBindings"), shape: "text", compact: "summary" },
    health: { label: t("bindingHealth"), shape: "status", compact: "status" },
    actions: { label: repo("actions"), shape: "action" }
  });
  if (denied) return <>{header}<Alert status="warning">{t("denied")}</Alert></>;
  if (connecting && !salesClosed && result?.data && !result.data.items.length && !after) {
    return <GitLabConnection client={client} progress={{ items: [{ id: "source", label: repo("gitLabTitle") }], current: 0 }}
      onBack={id => { connect(false); if (id) open("project-repositories"); }}
      onDenied={() => { connect(false); deny(true); }} onExpired={onExpired} />;
  }
  if (!salesClosed && source?.provider === "GITLAB") return <GitLabAccessPage client={client} source={source.id}
    project={project.id} matrixLogin={matrixLogin} progress={{ items: [{ id: "source", label: source.name }], current: 0 }}
    onBack={() => select(undefined)} onDenied={() => deny(true)} onExpired={onExpired} />;
  return <>{header}<Read result={result}>{entries => <>
    {!entries.items.length ? <>
      <p>{t("noConnections")}</p>
      {!salesClosed && !after && <div className={styles.row}>
        <Button size="small" variant="secondary" data-action="connection-setup" onClick={() => connect(true)}>
          {repo("setupAccess")}
        </Button>
      </div>}
    </> : <>
      <Table data-directory variant="directory" mobileLayout="grid" compact={columns.compact} aria-label={t("pages.connections")}>
        {columns.head}
        <tbody>{entries.items.map(row => {
          const label = row.source;
          const pending = row.repositories - row.ready - row.unavailable;
          return <Table.Row key={row.id} data-connection-id={row.id} detailLabel={repo("details") + " · " + row.id}>
            <td {...columns.cell("name")}>
              <strong><bdi>{label?.name ?? row.id}</bdi></strong>
              {label && <span data-row-extra className={styles.parent}>{label.provider === "GITLAB" ? "GitLab" : "Git"}
                {label.personal && " · " + t("personal")} · <bdi>{row.id}</bdi></span>}
            </td>
            <td {...columns.cell("access")}>{t(label ? "canDiscover" : "boundOnly")}</td>
            <td {...columns.cell("usage")}>{row.repositories > 0 && openRepositories ?
              <Table.PrimaryAction data-action="connection-repositories" ref={button => {
                if (button && restore.current === row.id) { restore.current = undefined; button.focus({ preventScroll: true }); }
              }} aria-label={t("showBindings", { count: row.repositories }) + " · " + row.id}
                onClick={() => openRepositories(row.id, pages)}>{t("showBindings", { count: row.repositories })}</Table.PrimaryAction>
              : t("noBindings")}</td>
            <td {...columns.cell("health")}><div className={styles.review}>
              {row.repositories === 0 && "—"}
              {row.ready > 0 && <Badge status="success">{t("readyCount", { count: row.ready })}</Badge>}
              {pending > 0 && <Badge status="info">{t("pendingCount", { count: pending })}</Badge>}
              {row.unavailable > 0 && <Badge status="warning">{t("unavailableCount", { count: row.unavailable })}</Badge>}
            </div></td>
            <td {...columns.cell("actions")}>{label?.provider === "GITLAB" && !salesClosed ?
              <Button variant="ghost" size="small" data-action="connection-access" aria-label={t("authorize") + " · " + row.id}
                onClick={() => select(row.id)}>{t("authorize")}</Button> : "—"}</td>
          </Table.Row>;
        })}</tbody>
      </Table>
      <p>{t("sourcesHint")}</p>
    </>}
    <Paging pages={pages} next={entries.nextAfter} browse={keys => { select(undefined); browse(keys); }} />
  </>}</Read></>;
}

function Executors({ header, ...props }: PanelProps & { header: ReactNode }) {
  const { routes, tenant, credential, project, onExpired, open } = props;
  const t = useTranslations("ProjectWorkspace");
  const [pages, browse] = useState<string[]>([]);
  const [selected, select] = useState<string>();
  const after = pages.at(-1);
  const client = useMemo(() => repositoryBindingsClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const load = useMemo(() => (signal: AbortSignal) => client.sources(after, signal), [client, after]);
  const result = useProjectRead(load, onExpired);
  const source = result?.data?.items.find(item => item.id === selected);
  const query = useMemo(() => source ? (signal: AbortSignal) =>
    setupClient(tenant, credential, signal, routes).pool(source.id) : undefined, [source, tenant, credential, routes]);
  const members = useProjectRead(query, onExpired);
  if (members?.error === "denied") return <>{header}<Alert status="warning">{t("denied")}</Alert></>;
  return <>{header}<Read result={result}>{entries => <>
    <div className={styles.row}><span>{t("poolHint")}</span>
      <Button variant="secondary" size="small" onClick={() => open("project-repositories")}>{t("pages.project-repositories")}</Button></div>
    {!entries.items.length && <p>{t("noSources")}</p>}
    <ul>{entries.items.map(item => <li key={item.id}>
      <div className={styles.row}>
        <div className={styles.scope}><strong>{item.name}</strong><bdi>{item.id}</bdi>
          <Badge status="neutral">{item.provider === "GITLAB" ? "GitLab" : "Git"}</Badge>{item.personal && t("personal")}</div>
        <Button size="small" variant="ghost"
          aria-expanded={item === source} onClick={() => select(item === source ? undefined : item.id)}>
          {t("members")}</Button>
      </div>
      {item === source && <Read result={members}>{slots => slots.length ? <ul>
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
  </>}</Read></>;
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
