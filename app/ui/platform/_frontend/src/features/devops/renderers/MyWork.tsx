import { lazy, Suspense, useEffect, useLayoutEffect, useMemo, useRef, useState, type Ref } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ArrowRight, ChartNoAxesCombined, ChevronRight, ClipboardCheck, Folder, GitPullRequest, History, Workflow } from "lucide-react";
import { RefreshButton, Badge, Button, Card, ExpandableFilters, ExpandableSearch, TablePagination, Tabs, Typography, type SiderAction } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import { useProjectRead } from "./useProjectRead";
import { personalWork, type ResourceChoice, type WorkChange, type WorkReview } from "../repositories/provisioning";
import styles from "./MyWork.module.css";

export type VisitRecord = { project: string; page: string };
type Tab = "pending" | "changes" | "releases";
export type WorkView = { tab?: Tab; query?: string; filter?: string; page?: number; anchor?: string };
type Props = {
  projects: ResourceChoice[]; subjectId?: string; closed: boolean;
  tenant: string; credential: string; routes: DeliveryRoutes; onExpired(): void; refreshing: boolean; refresh(): void;
  menu: SiderAction[]; recent: VisitRecord[]; reviewRef: Ref<HTMLButtonElement>;
  view: WorkView; setView(value: WorkView): void;
  openProject(id: string): void; openDirectory(): void; openPage(id: string, project?: string): void;
  openReview(project?: string, review?: WorkReview): void; openChange(project: string, change: WorkChange): void;
};

const HistoryDialog = lazy(async () => ({ default: (await import("./CheckMetrics")).CheckMetricsDialog }));

const pageSize = 6;
const releaseOrder = { FAILED: 0, BLOCKED: 1, APPROVED: 2, RELEASING: 3, WAITING_APPROVAL: 4, SUCCEEDED: 5, REJECTED: 6, EXPIRED: 7, CANCELLED: 8 };

export function MyWork({ projects, subjectId, closed, menu, recent, reviewRef, openProject, openDirectory, openPage,
  view, setView, openReview, openChange, tenant, credential, routes, onExpired, refreshing, refresh }: Props) {
  const t = useTranslations("PipelineConsole");
  const metrics = useTranslations("CheckMetrics");
  const [history, showHistory] = useState(false);
  const review = useTranslations("ReleaseFlow");
  const collection = useTranslations("Collection");
  const locale = useLocale();
  const [now, setNow] = useState(Date.now);
  // Keep only the shape of the toolbar while access is checked again.
  const [pendingTools, setPendingTools] = useState<{ sections: Tab[]; search: boolean; filter: boolean }>();
  const origin = useRef<HTMLButtonElement>(null);
  const request = useMemo(() => subjectId && !refreshing ? (signal: AbortSignal) =>
    personalWork(routes, tenant, credential, subjectId, projects, signal) : undefined, [routes, tenant, credential, subjectId, projects, refreshing]);
  const response = useProjectRead(request, onExpired, () => {
    setPendingTools(undefined);
    setNow(Date.now);
  });
  const work = useMemo(() => response?.data ?? [], [response]);
  const complete = !!response?.data;
  const loading = refreshing || (!!request && !response);
  useLayoutEffect(() => { if (complete) origin.current?.focus(); }, [complete]);
  const approvals = useMemo(() => work.flatMap(({ project, summary }) =>
    !closed && summary.review && Date.parse(summary.review.expiresAt) > now
      ? [{ project, item: summary.review, kind: "review" as const }] : [])
    .sort((a, b) => Date.parse(a.item.expiresAt) - Date.parse(b.item.expiresAt)), [work, closed, now]);
  const deadline = approvals[0]?.item.expiresAt;
  useEffect(() => {
    if (!deadline) return;
    const tick = setTimeout(() => setNow(Date.now), Math.min(2147483647, Math.max(0, Date.parse(deadline) - now)));
    return () => clearTimeout(tick);
  }, [deadline, now]);

  const changes = useMemo(() => work.flatMap(({ project, summary }) =>
    summary.replays.map(item => ({ project, item, kind: "change" as const })))
    .sort((a, b) => Date.parse(b.item.updatedAt) - Date.parse(a.item.updatedAt)), [work]);
  const releases = useMemo(() => work.flatMap(({ project, summary }) => summary.release
    ? [{ project, item: summary.release, kind: "release" as const }] : [])
    .sort((a, b) => releaseOrder[a.item.state] - releaseOrder[b.item.state]), [work]);
  const failures = useMemo(() => changes.filter(({ item }) => item.checkState === "FAILED"), [changes]);
  const pending = useMemo(() => [...approvals, ...failures], [approvals, failures]);
  const onlyReviews = complete && !!approvals.length && !failures.length;
  const onlyFailures = complete && !!failures.length && !approvals.length;
  const names = { pending: onlyReviews ? review("review.title") : onlyFailures ? t("fixCheck") : t("workQueue"),
    changes: t("myChanges"), releases: t("workReleases") };
  // One inbox, driven by the person's work, never by a role name or an implicit project.
  const available: Tab[] = [];
  if (pending.length || !complete || (!changes.length && !releases.length)) available.push("pending");
  if (changes.length) available.push("changes");
  if (releases.length) available.push("releases");
  const sections = pendingTools?.sections ?? available;
  const tab = view.tab && sections.includes(view.tab) ? view.tab : sections[0] ?? "pending";
  const query = tab === view.tab ? view.query : undefined;
  const source = tab === "changes" ? changes : tab === "releases" ? releases : pending;
  const options = useMemo(() => {
    if (tab === "pending") return approvals.length && failures.length
      ? [{ value: "review", label: review("review.title") }, { value: "change", label: t("fixCheck") }] : [];
    if (tab === "changes") return [...new Set(changes.map(row => row.item.checkState))].map(value => ({
      value, label: t(value === "FAILED" ? "fixCheck" : "SUCCEEDED")
    }));
    return [...new Set(releases.map(row => row.item.state))].map(value => ({ value, label: review(`state.${value}`) }));
  }, [tab, approvals, failures, changes, releases, review, t]);
  const filter = tab === view.tab && options.length > 1 && options.some(option => option.value === view.filter) ? view.filter : undefined;
  const uniform = tab === "pending" && (onlyReviews || onlyFailures || !!filter);
  const items = filter ? source.filter(row => filter === (row.kind === "release" ? row.item.state :
    row.kind === "change" && tab === "changes" ? row.item.checkState : row.kind)) : source;
  const term = query?.trim().toLowerCase();
  const matches = term ? items.filter(({ item, project }) =>
    ["runId" in item ? "" : item.title ?? "", project.name, project.id, ...("runId" in item
      ? [item.pipelineId, item.runId, t("changeRef", { number: item.changeNumber })] : ["v" + item.version])]
      .some(value => value.toLowerCase().includes(term))) : items;
  const pages = Math.max(1, Math.ceil(matches.length / pageSize));
  const page = tab === view.tab ? Math.min(view.page ?? 1, pages) : 1;
  const offset = (page - 1) * pageSize;
  const fmt = useMemo(() => new Intl.DateTimeFormat(locale, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }), [locale]);
  const visits = recent.flatMap(record => {
    const project = projects.find(p => p.id === record.project);
    const link = menu.find(item => !item.disabled && item.id === record.page);
    return project && link ? [{ link, project }] : [];
  });
  const shortcuts = menu.filter(item => ["requirements", "project-changes", "software-releases"].includes(item.id) && !item.disabled);
  const namedProjects = new Map(projects.map(p => [p.id, p.name]));
  const ordered = Array.from(new Set([...visits.map(record => record.project.id), ...namedProjects.keys()]));
  const changeTab = (key: string) => setView({ tab: sections.find(section => section === key) });
  const count = complete && pending.length > 0 && <span className={styles.count}>{pending.length}</span>;
  const showSearch = pendingTools?.search ?? (source.length > 1 || query !== undefined);
  const showFilter = pendingTools?.filter ?? (options.length > 1);
  function refreshWork() {
    setPendingTools({ sections, search: showSearch, filter: showFilter });
    refresh();
  }
  const navigation = sections.length > 1 ? <Tabs.List variant="highlight" className={styles.tabs} aria-label={t("myWork")}>
    {sections.map(key => <Tabs.Trigger key={key} value={key} disabled={loading} data-work-tab={key}>
      {names[key]}{key === "pending" && count}
    </Tabs.Trigger>)}
  </Tabs.List> : <div className={styles.heading}><Typography.Title as="h2" level={3}>{names[tab]}</Typography.Title>{count}</div>;
  const canOpenFlow = menu.some(item => item.id === "compose" && !item.disabled);

  return <div className={styles.desk} data-my-work data-inbox={complete ? "ready" : response?.error ?? (loading ? "loading" : "project")}>
    <Tabs.Root className={styles.primary} value={tab} onValueChange={changeTab}>
      <div className={styles.bar}>
        <ExpandableSearch available={showSearch} disabled={loading} name="work-search" toggleAction="filter-work" label={t("workSearch")}
          labels={{ clearSearch: collection("clearSearch"), collapseSearch: collection("collapseSearch") }}
          expanded={query !== undefined} onExpandedChange={open => setView({ tab, filter, page: !open && term ? 1 : page, query: open ? "" : undefined })}
          maxLength={120} value={query ?? ""} onChange={query => setView({ tab, filter, query })}>{navigation}</ExpandableSearch>
        {showFilter && <ExpandableFilters key={tab} label={collection("filters")} filter={{
          id: "work-" + tab, label: tab === "pending" ? t("workType") : collection("status"), disabled: loading,
          value: filter ?? "", defaultValue: "", onChange: value => setView({ tab, query, filter: value }),
          options: [{ value: "", label: tab === "pending" ? t("allWork") : collection("allStatuses") }, ...options]
        }} />}
        {subjectId && <RefreshButton label={t("refresh")} data-action="refresh-my-work" refreshing={loading} onClick={refreshWork} />}
      </div>
      <Tabs.Content value={tab} key={tab} inset="none" aria-label={names[tab]}>
        {loading && <Card.Loading label={t("loadingWork")} rows={3} />}
        {response?.error && <div role="alert" className={styles.empty}>{t("workUnavailable")}</div>}
        {matches.slice(offset, offset + pageSize).map(row => {
          const { project } = row;
          const key = project.id + "/" + (row.kind === "change" ? row.item.runId : row.kind + "/" + row.item.version);
          const Icon = row.kind === "review" ? ClipboardCheck : row.kind === "change" ? GitPullRequest : Workflow;
          const stamp = row.kind === "review" ? row.item.expiresAt : row.kind === "change" ? row.item.updatedAt : undefined;
          const title = row.kind === "change" ? t("changeRef", { number: row.item.changeNumber })
            : row.item.title ?? t("reviewBatch", { version: row.item.version });
          const caption = row.kind === "change" ? row.item.pipelineId : row.item.title ? t("reviewBatch", { version: row.item.version }) : "";
          const status = row.kind === "review" ? t("waitingReview") : row.kind === "change"
            ? t(row.item.checkState === "FAILED" ? "fixCheck" : "SUCCEEDED") : review(`state.${row.item.state}`);
          const tone = row.kind === "review" ? "warning" : row.kind === "change"
            ? row.item.checkState === "FAILED" ? "danger" : "success"
            : row.item.state === "SUCCEEDED" ? "success" : ["BLOCKED", "FAILED"].includes(row.item.state) ? "danger"
            : row.item.state === "WAITING_APPROVAL" ? "neutral" : "info";
          return <Button key={key} ref={key === view.anchor ? origin : undefined}
            variant="ghost" className={styles.row} data-work-kind={row.kind} data-uniform={uniform || undefined}
            data-work-review={row.kind === "review" ? project.id : undefined}
            data-work-release={row.kind === "release" ? project.id : undefined}
            data-work-change={row.kind === "change" ? row.item.runId : undefined}
            disabled={row.kind === "release" && !canOpenFlow}
            onClick={() => {
              setView({ ...view, tab, page, anchor: key });
              if (row.kind === "review") openReview(project.id, row.item);
              else if (row.kind === "change") openChange(project.id, row.item);
              else openPage("work-release", project.id);
            }}>
            <span className={styles.symbol}><Icon aria-hidden /></span>
            <span className={styles.subject}><strong title={title}>{title}</strong>
              <small title={row.kind === "change" ? row.item.pipelineId : undefined}><bdi>{project.name}</bdi>{caption && <> · {caption}</>}</small></span>
            {stamp && <time dateTime={stamp} title={stamp}>{row.kind === "review"
              ? t("workDeadline", { time: fmt.format(new Date(stamp)) }) : fmt.format(new Date(stamp))}</time>}
            {!uniform && <Badge status={tone}>{status}</Badge>}
          </Button>;
        })}
        {tab === "pending" && !complete && !refreshing && !pendingTools && <Button variant="ghost" ref={reviewRef} className={styles.row} data-action="project-review"
          aria-label={review("review.title")} onClick={() => openReview()}>
          <span className={styles.symbol}><ClipboardCheck aria-hidden /></span>
          <span className={styles.subject}><strong>{review("review.title")}</strong><small>{t("viewReviews")}</small></span>
          <ChevronRight aria-hidden />
        </Button>}
        {complete && !matches.length && <Typography.Text tone="muted" className={styles.empty}>
          {term ? collection("noMatchingItems") : t("emptyWork")}
        </Typography.Text>}
        {(pages > 1 || (tab === "changes" && !!changes.length)) && <div className={styles.foot}>
          {tab === "changes" && <span>{t("replayLimit")}</span>}
          {pages > 1 && <TablePagination mode="cursor" labels={{ previous: collection("previous"), next: collection("next"),
            summary: t("workResults", { page, pages }) }}
            previous={page > 1 ? () => setView({ ...view, tab, anchor: undefined, page: page - 1 }) : undefined}
            next={page < pages ? () => setView({ ...view, tab, anchor: undefined, page: page + 1 }) : undefined} />}
        </div>}
      </Tabs.Content>
    </Tabs.Root>
    <aside className={styles.secondary}>
      <section aria-label={t("myProjects")}>
        <div className={styles.heading}>
          <Typography.Title as="h2" level={3}>{t("myProjects")}</Typography.Title>
          <Button variant="ghost" size="small" data-action="all-projects" onClick={openDirectory}>
            {t("allProjects")}<ArrowRight aria-hidden />
          </Button>
        </div>
        {refreshing && <Card.Loading rows={2} />}
        {ordered.slice(0, 4).map(id => <Button className={styles.link} variant="ghost" key={id}
          data-work-project={id} onClick={() => openProject(id)}>
          <Folder aria-hidden /><span title={id}>{namedProjects.get(id)}</span><ChevronRight aria-hidden />
        </Button>)}
        {!!projects.length && <Button variant="ghost" className={styles.link} data-action="check-history"
          aria-haspopup="dialog" onClick={() => showHistory(true)}>
          <ChartNoAxesCombined aria-hidden /><span>{metrics("history")}</span><ChevronRight aria-hidden />
        </Button>}
      </section>
      {visits.length ? <section aria-label={t("recent")}>
        <div className={styles.heading}><Typography.Title as="h2" level={3}>{t("recent")}</Typography.Title></div>
        {visits.map(({ project, link }) => <Button key={project.id + "/" + link.id}
          variant="ghost" className={styles.link} data-recent={link.id} aria-haspopup={link.dialog ? "dialog" : undefined}
          onClick={() => openPage(link.id, project.id)}>
          <History aria-hidden /><span>{link.label}<small>{project.name}</small></span><ChevronRight aria-hidden />
        </Button>)}
      </section> : shortcuts.length ? <section aria-label={t("quickLinks")}>
        <div className={styles.heading}><Typography.Title as="h2" level={3}>{t("quickLinks")}</Typography.Title></div>
        {shortcuts.map(({ id, label, icon: Icon }) => <Button className={styles.link} key={id} variant="ghost"
          data-work-link={id} onClick={() => openPage(id)}>
          <Icon aria-hidden /><span>{label}</span><ChevronRight aria-hidden />
        </Button>)}
      </section> : null}
    </aside>
    {history && !!projects.length && <Suspense fallback={<p role="status">{metrics("loading")}</p>}>
      <HistoryDialog key={projects.map(p => p.id).join("/")} projects={projects} tenant={tenant} routes={routes}
        credential={credential} onExpired={onExpired} close={() => showHistory(false)} />
    </Suspense>}
  </div>;
}
