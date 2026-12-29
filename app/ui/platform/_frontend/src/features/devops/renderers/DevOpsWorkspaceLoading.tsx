import { useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import { Card, LoadingFeedback, Skeleton, Typography } from "@ui/xiak";
import type { DevOpsView } from "./devOpsMenu";
import styles from "./MyWork.module.css";

// Shared by the installation check, the code split and the initial project
// read. Keep this surface free of clients, project choices and commands.
export function DevOpsWorkspaceLoading({ view }: { view: DevOpsView }) {
  const t = useTranslations("PipelineConsole");
  const tab = useSearchParams()?.get("tab");
  if (tab) return <Card.Loading label={t("loadingWorkspace")} />;
  const personal = view === "overview";
  return <LoadingFeedback label={t(personal ? "loadingWork" : "loadingWorkspace")}>
    <div aria-hidden="true" data-workspace-loading={view} className={personal ? styles.desk : styles.deliveryPending}>
      {personal ? <>
        <div className={styles.primary}>
          <div className={styles.bar}><Typography.Title as="h2" level={3}>{t("workQueue")}</Typography.Title></div>
          <Card.Loading rows={3} />
        </div>
        <div className={styles.secondary}>
          <section>
            <div className={styles.heading}><Typography.Title as="h2" level={3}>{t("myProjects")}</Typography.Title></div>
            <Card.Loading rows={2} />
          </section>
        </div>
      </> : <>
        {view === "pipelines" && <Skeleton shape="control" className={styles.projectPending} />}
        <div>
          <Typography.Title as="h2" level={3}>{t(view === "environments" ? "views.environments" : "title")}</Typography.Title>
          {view === "environments" && <Typography.Text tone="muted">{t("environmentHint")}</Typography.Text>}
        </div>
        <Card.Loading />
      </>}
    </div>
  </LoadingFeedback>;
}
