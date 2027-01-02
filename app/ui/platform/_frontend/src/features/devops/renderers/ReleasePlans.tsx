"use client";

import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { CalendarRange } from "lucide-react";
import { Alert, Badge, Button, ContentPage, PageHeader, Spinner, Table } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ProjectAction, ResourceChoice } from "../repositories/provisioning";
import { requirementsClient, type ReleaseProgress } from "../repositories/requirements";
import { DirectoryTable, UtcTimestamp, useDirectoryPagination } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

const ReleaseComposer = lazy(() => import("./ReleaseComposer"));
const ProjectRequirements = lazy(() => import("./ProjectRequirements"));

type Props = {
  grants?: ReadonlySet<ProjectAction>; onRefreshGrants?(): void;
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; pipelines?: ResourceChoice[];
  subjectId?: string; salesClosed: boolean; backLabel?: string; onBack(): void; onExpired(): void;
};

export default function ReleasePlans(props: Props) {
  const { project, routes, tenant, credential, backLabel, onBack, onExpired } = props;
  const t = useTranslations("ReleasePlans");
  const r = useTranslations("Requirements");
  const collection = useTranslations("Collection");
  const [release, select] = useState<string>();
  const [revision, refresh] = useState(0);
  const [pages, browse] = useState<string[]>([]);
  const after = pages.at(-1);
  const client = useMemo(() => requirementsClient(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const read = useMemo(() => release ? undefined : (signal: AbortSignal) => client.releasePlans(after, signal), [release, client, after]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const { paginate } = useDirectoryPagination({ cursors: pages, browse, next: result?.data?.nextAfter });
  const top = useRef<HTMLElement>(null);
  const returning = useRef<string>(undefined);
  useEffect(() => {
    if (release) return;
    if (!returning.current) top.current?.focus();
    else if (result) {
      const row = Array.from(top.current?.querySelectorAll<HTMLElement>("[data-release-name]") ?? [])
        .find(el => el.dataset.releaseName === returning.current);
      (row?.querySelector<HTMLButtonElement>("button[data-action=open-plan]") ?? top.current)?.focus();
      returning.current = undefined;
    }
  }, [release, result]);
  if (release) return <PlanDetails {...props} release={release} client={client}
    onBack={() => { returning.current = release; select(undefined); }} />;
  const columns = Table.columns({
    release: { label: r("release"), shape: "identity", compact: "main" },
    dates: { label: t("dates"), shape: "date", compact: "summary" },
    total: { label: t("count"), shape: "number" },
    reviewed: { label: t("reviewed"), shape: "number" },
    accepted: { label: t("accepted"), shape: "number", compact: "status" }
  });
  return <section className={styles.workspace} data-release-plans={project.id} ref={top} tabIndex={-1} aria-label={t("title")}>
    <PageHeader title={t("title")} context={project.name} back={{ label: backLabel ?? r("back"), onClick: onBack }}
      refresh={{ action: "refresh-plans", label: r("refresh"), refreshing: !result,
        onClick: () => { if (result?.error) browse([]); refresh(n => n + 1); } }} />
    <DirectoryTable aria-label={t("title")} columns={columns} page={paginate(result?.data?.items ?? [])}
      loading={!result} empty={{ icon: <CalendarRange />, title: t("empty"), description: t("emptyHelp") }}
      error={result?.error && <Alert status="warning">{r(result.error)}</Alert>}>
      {item => <Table.Row key={item.release} data-release-name={item.release}
        detailLabel={collection("rowDetails", { name: item.release })}>
        <td {...columns.cell("release")}>
          <Table.PrimaryAction data-action="open-plan" onClick={() => select(item.release)}>{item.release}</Table.PrimaryAction>
        </td>
        <td {...columns.cell("dates")}>
          <UtcTimestamp value={item.firstPlannedAt} precision="minute" />
          {item.firstPlannedAt !== item.lastPlannedAt && <> – <UtcTimestamp value={item.lastPlannedAt} precision="minute" /></>}
        </td>
        <td {...columns.cell("total")}>{item.total}</td>
        <td {...columns.cell("reviewed")}>{item.reviewed}</td>
        <td {...columns.cell("accepted")}>{item.accepted} / {item.total}</td>
      </Table.Row>}
    </DirectoryTable>
  </section>;
}

function PlanDetails({ release, client, ...props }: Props & { release: string; client: ReturnType<typeof requirementsClient> }) {
  const { project, onBack, onExpired, pipelines } = props;
  const t = useTranslations("ReleasePlans");
  const r = useTranslations("Requirements");
  const [entry, enter] = useState<"joint" | { id: string; latest: number }>();
  const [revision, refresh] = useState(0);
  const top = useRef<HTMLElement>(null);
  const read = useMemo(() => entry ? undefined : (signal: AbortSignal) => client.releaseProgress(release, signal),
    [entry, client, release]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const data = result?.data;
  useEffect(() => { if (!entry) top.current?.focus(); }, [entry]);
  if (entry) {
    const child = { ...props, onBack: () => enter(undefined), backLabel: t("backDetail") };
    return <Suspense fallback={<Spinner />}>{entry === "joint" ?
      <ReleaseComposer {...child} plannedRelease={release} pipelines={pipelines ?? []} /> :
      <ProjectRequirements {...child} entry={{ ...entry, release }} />}</Suspense>;
  }
  const showJoint = data && (data.batch && !data.batch.archived ||
    data.members.length > 0 && data.members.every(m => m.state === "REVIEWED") && data.status !== "CONFLICT");
  return <section className={styles.workspace} ref={top} tabIndex={-1} aria-label={release} data-release-progress={data?.status}>
    <PageHeader title={release} context={project.name} back={{ action: "back-plans", label: t("back"), onClick: onBack }}
      refresh={{ action: "refresh-progress", label: r("refresh"), refreshing: !result, onClick: () => refresh(n => n + 1) }}
      actions={showJoint && !!pipelines?.length && <Button data-action="plan-batch" variant="secondary"
        onClick={() => enter("joint")}>{t("joint")}</Button>} />
    {result?.error ? <Alert status="warning">{r(result.error)}</Alert> : !data ? <Spinner /> :
      data.status === "EMPTY" || data.status === "LIMIT" ? <Alert status="warning">{t(`status.${data.status}`)}</Alert> :
        <Progress data={data} open={(id, latest) => enter({ id, latest })} />}
  </section>;
}

function Progress({ data, open }: { data: ReleaseProgress; open(id: string, latest: number): void }) {
  const t = useTranslations("ReleasePlans");
  const r = useTranslations("Requirements");
  const collection = useTranslations("Collection");
  const plan = useTranslations("ReleasePlan");
  const { batch, members, status } = data;
  const done = members.filter(row => row.state === "ACCEPTED").length;
  const columns = Table.columns({
    name: { label: r("requirement"), shape: "identity", compact: "main" },
    date: { label: r("plannedAt"), shape: "date" },
    tasks: { label: t("tests"), shape: "text" },
    delivery: { label: t("deployment"), shape: "text", compact: "summary" },
    state: { label: r("state"), shape: "status", compact: "status" }
  });
  return <>
    <section className={styles.taskGate} aria-label={t("latest")} data-plan-batch={batch?.state}>
      <div className={styles.row}>
        <strong>{t("latest")}</strong>
        {!batch ? <span>{t("unplanned")}</span> : <>
          <span>v{batch.version}</span>
          <Badge status={batch.archived ? "neutral" : "info"}>{t(`states.${batch.state}`)}</Badge>
          {batch.archived && <span>{t("archived")}</span>}
          <UtcTimestamp value={batch.recordedAt} precision="minute" />
          {batch.approvedBy && <span>{t("approvedBy")} · <bdi>{batch.approvedBy}</bdi></span>}
          <Table.Identifier value={batch.digest} />
        </>}
      </div>
      {batch && <>
        <div className={styles.row}>{t("window")} <UtcTimestamp value={batch.plan.opensAt} /> – <UtcTimestamp value={batch.plan.closesAt} /></div>
        <details><summary>{plan("frozen", { count: batch.plan.requirements.length })} · {t(batch.matches ? "match" : "changed")}</summary>
          <ul>{batch.plan.requirements.map(item => <li key={item.id}>{item.id} · v{item.version}</li>)}</ul>
        </details>
      </>}
    </section>
    <section className={styles.taskGate} aria-label={t("readiness")}>
      <div className={styles.row}>
        <strong>{t("readiness")}</strong>
        <Badge status={status === "CONFLICT" ? "danger" : status === "ACCEPTED" ? "success" : "info"}>{t(`status.${status}`)}</Badge>
        <span>{t("acceptedCount", { count: done, total: members.length })}</span>
        {data.acceptanceDigest && <span className={styles.row} data-acceptance-digest="">{t("digest")}<Table.Identifier value={data.acceptanceDigest} /></span>}
        <span>{t("observed")} <UtcTimestamp value={data.observedAt} precision="minute" /></span>
      </div>
      {status === "CONFLICT" && <Alert status="warning">{t("blocked")}</Alert>}
      {done > 0 && <p>{t("snapshot")}</p>}
    </section>
    <ContentPage.Directory>
      <Table data-directory aria-label={t("count")} variant="directory" mobileLayout="grid" compact={columns.compact}>
        {columns.head}
        <tbody>{members.map(row => {
          const check = row.deliveryCheck, gate = row.taskGate;
          const verified = check?.items.filter(item => item.status === "DEPLOYED").length;
          const accepted = row.state === "ACCEPTED";
          const canAccept = check?.status === "READY" && (!gate || gate.status === "READY");
          return <Table.Row key={row.id} data-plan-member={row.id} detailLabel={collection("rowDetails", { name: row.title })}>
            <td {...columns.cell("name")}>
              <Table.PrimaryAction data-action="plan-requirement" onClick={() => open(row.id, row.version)}>{row.title}</Table.PrimaryAction>
              <small data-row-extra><bdi>{row.id}</bdi> · v{row.version}</small>
            </td>
            <td {...columns.cell("date")}><UtcTimestamp value={row.plannedAt} precision="minute" /></td>
            <td {...columns.cell("tasks")}>{gate ? <>{r(`tasks.${gate.status}`)} · {gate.passed}/{gate.total}</> : t("notTracked")}</td>
            <td {...columns.cell("delivery")}>{check ? r(`delivery.${check.status}`, { count: verified ?? 0, total: check.items.length })
              : t(row.changes.length ? "unchecked" : "noRuns")}</td>
            <td {...columns.cell("state")}><Badge status={accepted ? "success" : canAccept ? "info" :
              row.state === "DEFECT" || check?.status === "BLOCKED" ? "warning" : "neutral"}>{canAccept ? t("ready") : r(row.state)}</Badge></td>
          </Table.Row>;
        })}</tbody>
      </Table>
    </ContentPage.Directory>
  </>;
}
