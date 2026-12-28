"use client";

import { useCallback, useState } from "react";
import { useTranslations } from "next-intl";
import { CalendarClock, ChevronRight, FileCheck2, FlaskConical, Link2, ScanSearch } from "lucide-react";
import { Alert, Badge, Button, Card, ContentPage, Dialog, NativeSelect } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { taskCatalog, type CatalogTask } from "../repositories/taskCatalog";
import { useProjectRead } from "./useProjectRead";
import styles from "./TaskMarket.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  onBack(): void; onExpired(): void;
};
const icons = { GO_TEST: FlaskConical, GO_VET: ScanSearch, PLAN_REVIEW: FileCheck2, PLAN_WINDOW: CalendarClock, PLAN_CHANGES: Link2 };
const inputs = ["SOURCE_SNAPSHOT", "RELEASE_PLAN"] as const;

export default function TaskMarket({ routes, tenant, project, credential, onBack, onExpired }: Props) {
  const t = useTranslations("TaskMarket");
  const [filter, setFilter] = useState("ALL");
  const [revision, reload] = useState(0);
  const [selected, select] = useState<CatalogTask["id"]>();
  const read = useCallback((signal: AbortSignal) => taskCatalog(routes, tenant, project.id, credential, signal),
    [routes, tenant, project.id, credential]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const detail = result?.data?.find(task => task.id === selected);
  return <section className={styles.workspace} aria-label={t("title")} data-task-market={project.id}>
    <ContentPage.Heading title={t("title")} scrollKey="task-market" focus
      back={{ action: "back", label: t("back"), placement: "above", onClick: onBack }}
      refresh={{ action: "refresh-task-market", label: t("refresh"), refreshing: !result,
        onClick: () => { select(undefined); reload(n => n + 1); } }} />
    <div className={styles.toolbar}>
      <div className={styles.line}>
        <strong><bdi>{project.name}</bdi>{project.name !== project.id && <> · <bdi>{project.id}</bdi></>}</strong>
        {result?.data && <Badge status="info">{t("official")}</Badge>}
      </div>
      <label>{t("input")}
        <NativeSelect name="task-input" value={filter} disabled={!result?.data}
          onChange={e => setFilter(e.currentTarget.value)}>
          <option value="ALL">{t("ALL")}</option>
          {inputs.map(input => <option key={input} value={input}>{t(input)}</option>)}
        </NativeSelect>
      </label>
    </div>
    {!result ? <Card.Loading label={t("loading")} /> : result.error ?
      <Alert status="warning"><span role="alert">{t(result.error === "denied" || result.error === "missing" ? "denied" : "unavailable")}</span></Alert> :
      inputs.filter(input => filter === "ALL" || filter === input).map(input =>
        <section key={input} className={styles.group} aria-label={t(input)}>
          <div className={styles.line}>
            <h3>{t(input)}</h3>
            <span className={styles.hint}>{t(input === "SOURCE_SNAPSHOT" ? "FIXED_PIPELINE" : "READ_ONLY")}</span>
          </div>
          <div className={styles.grid}>
            {result.data.filter(task => task.input === input).map(task => {
              const Icon = icons[task.id];
              return <Button key={task.id} variant="secondary" className={styles.task} aria-haspopup="dialog"
                data-task-id={task.id} data-task-version={task.version} onClick={() => select(task.id)}>
                <span className={styles.icon}><Icon size={20} aria-hidden /></span>
                <span className={styles.copy}>
                  <span className={styles.line}><strong>{t(`names.${task.id}`)}</strong><Badge>v{task.version}</Badge></span>
                  <span className={styles.hint}>{t(`summary.${task.id}`)}</span>
                </span>
                <ChevronRight aria-hidden />
              </Button>;
            })}
          </div>
        </section>)}
    {detail && <Dialog open title={t(`names.${detail.id}`)} closeLabel={t("close")} onClose={() => select(undefined)}>
      <TaskDetail task={detail} />
    </Dialog>}
  </section>;
}

function TaskDetail({ task }: { task: CatalogTask }) {
  const t = useTranslations("TaskMarket");
  return <div className={styles.detail} data-task-detail={task.id}>
    <div className={styles.line}>
      <Badge status="info">{t("official")}</Badge><code>{task.id}</code><Badge>v{task.version}</Badge>
    </div>
    <p>{t(`summary.${task.id}`)}</p>
    <dl className={styles.facts}>
      <div><dt>{t("input")}</dt><dd>{t(task.input)}</dd></div>
      <div><dt>{t("output")}</dt><dd>{t(task.output)}</dd></div>
      <div><dt>{t("execution")}</dt><dd>{t(task.execution)} · {t("offline")}</dd></div>
      <div><dt>{t("permissions")}</dt><dd>{task.requiredActions.map(action => <code key={action}>{action}</code>)}</dd></div>
    </dl>
    {task.input === "SOURCE_SNAPSHOT" ? <>
      <p className={styles.hint}>{t("pipelineHint")}</p>
      <dl className={styles.facts}>
        <div><dt>{t("timeout")}</dt><dd>{t("timeouts", {
          seconds: task.limits.stepTimeoutSeconds, total: task.limits.runTimeoutSeconds
        })}</dd></div>
        <div><dt>{t("resources")}</dt><dd>{t("compute", {
          count: task.limits.cpuMillis / 1000, limit: task.limits.processLimit
        })}</dd></div>
        <div><dt>{t("memory")}</dt><dd>{task.limits.memoryBytes / 2 ** 30} GiB</dd></div>
        <div><dt>{t("writable")}</dt><dd>{task.limits.writableBytes / 2 ** 30} GiB</dd></div>
        <div><dt>{t("logs")}</dt><dd>{task.limits.maxLogBytes / 2 ** 20} MiB</dd></div>
        <div><dt>{t("toolchain")}</dt><dd><code>{task.toolchainDigest}</code></dd></div>
      </dl>
    </> : <p className={styles.hint}>{t("planHint")}</p>}
  </div>;
}
