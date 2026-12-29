import { useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import { Card, LoadingFeedback, PageHeader, Skeleton, Typography } from "@ui/xiak";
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
        <PageHeader title={t(`views.${view}`)}
          context={view === "pipelines" && <Skeleton shape="control" className={styles.projectPending} />} />
        {view === "environments" && <Typography.Text tone="muted">{t("environmentHint")}</Typography.Text>}
        <Card.Loading />
      </>}
    </div>
  </LoadingFeedback>;
}
