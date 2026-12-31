import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronRight, GitPullRequest } from "lucide-react";
import { Alert, Badge, Button, Card, CreateButton, Dialog, EmptyState, ExpandableFilters, FormField, Input, PageHeader, Table } from "@ui/xiak";
import { useDirectorySearch } from "./DirectoryTable";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { validName, validReason } from "../domain/teamTask";
import { teamClient, type TeamTask, type TeamCommand } from "../repositories/teamTasks";
import { useProjectRead } from "./useProjectRead";
import styles from "./TaskMarket.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  subjectId?: string; salesClosed: boolean; onBack(): void; onExpired(): void;
  renderCheck(tasks: TeamTask[], close: () => void, invalidate: (issue: Issue) => void): ReactNode;
};
type Issue = "denied" | "changed" | "unavailable";
type Client = ReturnType<typeof teamClient>;

export function TeamTasks({ routes, tenant, credential, project, subjectId, salesClosed, onBack, onExpired, renderCheck }: Props) {
  const t = useTranslations("TaskMarket.team");
  const m = useTranslations("TaskMarket");
  const collection = useTranslations("Collection");
  const client = useMemo(() => teamClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const [selected, select] = useState<TeamTask | "new" | "check">();
  const [refresh, setRefresh] = useState<{ n: number; saved?: TeamTask; search?: boolean; filters?: boolean; create?: boolean }>({ n: 0 });
  const [issue, setIssue] = useState<Issue>();
  const result = useProjectRead(issue ? undefined : client.list, onExpired, undefined, 0, refresh.n);
  const rows = result?.data;
  const { search, matches, empty } = useDirectorySearch("team-task-search", m("search"));
  const [status, setStatus] = useState("");
  const states = [...new Set(rows?.map(row => row.latest.state))];
  const filter = states.length > 1 && states.some(state => state === status) ? status : "";
  const visible = rows?.filter(row => (!filter || filter === row.latest.state) && matches(row.name, row.id));
  const failure = issue ?? result?.error;
  const loading = !failure && !result;
  const tools = loading ? refresh : {
    search: !!search.value || (rows?.length ?? 0) > 1, filters: states.length > 1, create: !!rows && rows.length < 16
  };
  const saved = refresh.saved;
  const found = saved && rows?.find(row => row.id === saved.id);
  function invalidate(problem: Issue) {
    select(undefined);
    setIssue(problem);
  }
  function reload(saved?: TeamTask) {
    if (saved) { search.onChange(""); setStatus(""); }
    select(undefined);
    setIssue(undefined);
    setRefresh({ ...tools, n: refresh.n + 1, saved });
  }
  return <section className={styles.workspace} data-team-tasks={project.id}>
    <PageHeader title={t("title")} context={project.name} scrollKey="team-tasks" focus
      search={tools.search ? { ...search, disabled: loading } : undefined}
      filters={tools.filters && <ExpandableFilters label={collection("filters")} filter={{
        id: "task-state", label: collection("status"), value: filter, defaultValue: "", onChange: setStatus, disabled: loading,
        options: [{ value: "", label: collection("allStatuses") }, ...states.map(value => ({ value, label: t(value) }))]
      }} />}
      back={{ label: m("back"), onClick: onBack }}
      refresh={{ action: "refresh-team-tasks", label: m("refresh"), refreshing: loading, onClick: () => reload() }}
      actions={!salesClosed && tools.create && <CreateButton data-action="create-team-task" label={t("create")}
        disabled={!rows} aria-haspopup="dialog" onClick={() => select("new")} />} />
    {failure ? <Alert status="warning"><span role="alert">{t(failure === "missing" ? "denied" : failure)}</span></Alert> :
      !rows ? <Card.Loading label={m("loading")} /> : <>
        <div className={styles.line}>
          <h3>{m("RELEASE_PLAN")}</h3>
          {rows.some(row => row.active) && <Button size="small" data-action="check-team-tasks" variant="secondary"
            onClick={() => select("check")}>{m("planCheck")}</Button>}
        </div>
        <span className={styles.hint}>{t("intro")}</span>
        {saved && <span role="status">{found?.revision === saved.revision && found.latest.definitionDigest === saved.latest.definitionDigest &&
          found.active?.definitionDigest === saved.active?.definitionDigest && found.action === saved.action ? t("saved") : t("changed")}</span>}
        {!rows.length ? <p>{t("empty")}</p> : !visible?.length && <EmptyState compact {...empty} />}
        <div className={styles.grid}>
          {visible?.map(row => <Button key={row.id} variant="secondary" className={styles.task} aria-haspopup="dialog"
            data-team-task={row.id} data-task-state={row.latest.state} onClick={() => select(row)}>
            <span className={styles.icon}><GitPullRequest size={20} aria-hidden /></span>
            <span className={styles.copy}>
              <span className={styles.line}><strong><bdi>{row.name}</bdi></strong>
                <Badge status={row.latest.state === "ACTIVE" ? "success" : "info"}>v{row.latest.version} · {t(row.latest.state)}</Badge></span>
              <span className={styles.hint}>{row.latest.state === "ACTIVE" ? t("rule", { count: row.latest.minimumPipelines }) :
                row.active ? t("inUse", { version: row.active.version, count: row.active.minimumPipelines }) : t("inactive")}</span>
            </span>
            <ChevronRight aria-hidden />
          </Button>)}
        </div>
      </>}
    {rows && selected && (selected === "check" ?
      renderCheck(rows.filter(row => row.active), () => select(undefined), invalidate) :
      <TaskEditor current={selected === "new" ? undefined : selected}
        client={client} salesClosed={salesClosed} subjectId={subjectId} onExpired={onExpired}
        onClose={() => select(undefined)} onSaved={reload} onIssue={invalidate} />)}
  </section>;
}

function TaskEditor({ client, current, salesClosed, subjectId, onExpired, onClose, onSaved, onIssue }: {
  client: Client; current?: TeamTask; onClose(): void; onSaved(value: TeamTask): void; onIssue(problem: Issue): void;
} & Pick<Props, "salesClosed" | "subjectId" | "onExpired">) {
  const t = useTranslations("TaskMarket.team");
  const m = useTranslations("TaskMarket");
  const [revision, show] = useState(current?.revision ?? 0);
  const [action, choose] = useState<TeamCommand["action"] | undefined>(current ? undefined : "SUBMIT");
  const [name, rename] = useState(current?.name ?? "");
  const [count, setCount] = useState(String(current?.latest.minimumPipelines ?? 2));
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const key = useRef<{ body: string; value: string }>(undefined);
  const request = useRef<AbortController>(undefined);
  const lead = useRef<HTMLDivElement>(null);
  const history = useMemo(() => current && revision < current.revision
    ? (signal: AbortSignal) => client.history(current, revision, signal) : undefined, [current, revision, client]);
  const previous = useProjectRead(history, onExpired, result => {
    if (result.error) onIssue(result.error === "missing" ? "denied" : result.error);
  });
  const row = history ? previous?.data : current;
  const target = action === "REVOKE" ? current?.active : current?.latest;
  const valid = validReason(reason) && (action !== "SUBMIT" || validName(name) && /^[1-8]$/.test(count));
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => { lead.current?.focus(); }, [row, action]);
  function close() {
    if (busy) return;
    if (action && current && !uncertain) { choose(undefined); setReason(""); }
    else if (uncertain) onIssue("unavailable");
    else onClose();
  }
  async function send() {
    if (!valid || !action || request.current || history || salesClosed && action !== "REVOKE") return;
    const common = { expectedRevision: current?.revision ?? 0, reason };
    const cmd: TeamCommand = action === "SUBMIT"
      ? { ...common, action, minimumPipelines: Number(count), ...(current ? { id: current.id } : { name }) }
      : { ...common, action, id: current!.id, definitionDigest: target!.definitionDigest };
    const body = JSON.stringify(cmd);
    if (key.current?.body !== body) key.current = { body, value: requestToken("console-") };
    const controller = new AbortController();
    request.current = controller;
    const timer = setTimeout(() => {
      controller.abort(); request.current = undefined; setBusy(false); setUncertain(true);
    }, 30000);
    setBusy(true);
    try {
      const result = await client.save(cmd, current, key.current.value, controller.signal);
      if (!controller.signal.aborted) onSaved(result);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) onExpired();
      else if (status === 403 || status === 404) onIssue("denied");
      else if (status === 409) onIssue("changed");
      else setUncertain(true);
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) { request.current = undefined; setBusy(false); }
    }
  }

  return <Dialog open busy={busy} title={action ? t(action) : name} closeLabel={m("close")} onClose={close}
    footer={action && <>
      <Button disabled={busy} variant="secondary" onClick={close}>{uncertain ? m("close") : t("cancel")}</Button>
      <Button data-team-confirm={action} disabled={!valid || busy} loading={busy} onClick={send}>{t(uncertain ? "retry" : "confirm")}</Button>
    </>}>
    <div className={styles.detail} ref={lead} tabIndex={-1} data-team-revision={row?.revision}>
      {action ? <>
        {current && <strong><bdi>{current.name}</bdi> · v{action === "SUBMIT" ? current.latest.version + 1 : target?.version}</strong>}
        {!current && <FormField label={t("name")} error={name && !validName(name) && t("nameError")}>
          <Input name="task-name" required value={name} disabled={busy || uncertain} onChange={e => rename(e.currentTarget.value)} />
        </FormField>}
        {action === "SUBMIT" ? <FormField width="short" label={t("minimum")} error={!/^[1-8]$/.test(count) && t("countError")}>
          <Input name="minimum-pipelines" required type="number" min={1} max={8} step={1} value={count}
            disabled={busy || uncertain} onChange={e => setCount(e.currentTarget.value)} />
        </FormField> : target && <>
          <span>{t("rule", { count: target.minimumPipelines })}</span><code>{target.definitionDigest}</code>
        </>}
        <span className={styles.hint}>{t(`impact.${action}`)}</span>
        <FormField label={t("reason")} error={reason && !validReason(reason) && t("reasonError")}>
          <Input name="task-reason" required value={reason} disabled={busy || uncertain} onChange={e => setReason(e.currentTarget.value)} />
        </FormField>
        {uncertain && <Alert status="warning"><span role="alert">{t("uncertain")}</span></Alert>}
      </> : !row ? <Card.Loading label={m("loading")} /> : <>
        <div className={styles.line}>
          <strong>{t("revision", { version: row.revision })}</strong>
          {row.revision > 1 && <Button data-action="older-team-task" size="small" variant="secondary"
            onClick={() => show(revision - 1)}>{t("older")}</Button>}
          {history && <Button data-action="current-team-task" size="small" variant="secondary"
            onClick={() => show(current!.revision)}>{t("current")}</Button>}
        </div>
        {history && <Alert status="info">{t("history")}</Alert>}
        {row.latest.state !== "ACTIVE" && <span>{row.active
          ? t("inUse", { version: row.active.version, count: row.active.minimumPipelines }) : t("inactive")}</span>}
        <div className={styles.line}><Badge>v{row.latest.version} · {t(row.latest.state)}</Badge>{t("rule", { count: row.latest.minimumPipelines })}</div>
        <dl className={styles.facts}>
          <div><dt>{t("author")}</dt><dd><Table.Identifier value={row.latest.author} /></dd></div>
          <div><dt>{t("event")}</dt><dd>{t(row.action)}<Table.Identifier value={row.actor} /><time dateTime={row.recordedAt}>{row.recordedAt}</time></dd></div>
          <div><dt>{t("reason")}</dt><dd><bdi>{row.reason}</bdi></dd></div>
          <div><dt>{m("definitionDigest")}</dt><dd><Table.Identifier value={row.latest.definitionDigest} /></dd></div>
        </dl>
        {!history && <div className={styles.line}>
          {!salesClosed && (row.latest.state === "PENDING" ? row.latest.author === subjectId
            ? <span className={styles.hint}>{t("independent")}</span>
            : (["APPROVE", "REJECT"] as const).map(item => <Button key={item} size="small" data-team-action={item}
              variant={item === "APPROVE" ? "primary" : "secondary"} onClick={() => choose(item)}>{t(item)}</Button>)
            : <Button size="small" data-team-action="SUBMIT" onClick={() => choose("SUBMIT")}>{t("revise")}</Button>)}
          {row.active && <Button size="small" variant="secondary" data-team-action="REVOKE" onClick={() => choose("REVOKE")}>
            {t("REVOKE")} · v{row.active.version}
          </Button>}
        </div>}
      </>}
    </div>
  </Dialog>;
}
