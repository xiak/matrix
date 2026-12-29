import { useTranslations } from "next-intl";
import { Badge } from "@ui/xiak";
import type { CatalogTask } from "../repositories/taskCatalog";
import type { ResolvedTask } from "../repositories/verificationGraph";
import styles from "./TaskMarket.module.css";

export function TaskDetail(props: { task: CatalogTask; resolved?: never } | { resolved: ResolvedTask; task?: never }) {
  const t = useTranslations("TaskMarket");
  const { resolved } = props;
  const task = resolved ? resolved.task : props.task;
  return <div className={styles.detail} data-task-detail={task.id}>
    {!resolved && <div className={styles.line}>
      <Badge status="info">{t("official")}</Badge><code>{task.id}</code><Badge>v{task.version}</Badge>
    </div>}
    {!resolved && <p>{t(`summary.${task.id}`)}</p>}
    {task.id === "SOURCE_FILE_SIZE" && <>
      <div className={styles.line}><Badge status="info">{t("script.reviewed")}</Badge>{t("script.boundary")}</div>
      <p className={styles.hint}>{t("script.rules")}</p>
    </>}
    <dl className={styles.facts}>
      {resolved ? <>
        <div><dt>{t("inputFrom")}</dt><dd>{t(resolved.inputFrom === "RUN_CHANGE" ? "fromChange" : "fromCheckout")}</dd></div>
        <div><dt>{t("parameters")}</dt><dd>{resolved.inputFrom === "RUN_CHANGE" ?
          <span data-parameter="mode">{t(resolved.parameters.mode)} <code>mode = {resolved.parameters.mode}</code></span> :
          "nodeId" in resolved ? <>
            <span data-parameter="fileSet">{t(`script.${resolved.parameters.fileSet}`)}</span>
            {" · "}<span data-parameter="maxFileKiB">{resolved.parameters.maxFileKiB} KiB</span>
          </> : t("none")}</dd></div>
      </> : <>
        <div><dt>{t("input")}</dt><dd>{t(task.input)}</dd></div>
        <div><dt>{t("output")}</dt><dd>{t(task.output)}</dd></div>
      </>}
      <div><dt>{t("execution")}</dt><dd>{t(task.execution)} · {t(task.network === "SOURCE_CONNECTION" ? "connection" : "offline")}</dd></div>
      {task.id === "SOURCE_FILE_SIZE" && <>
        <div><dt>{t("script.interpreter")}</dt><dd><code>{task.script.interpreter}</code></dd></div>
        <div><dt>{t("script.fileSet")}</dt><dd>{task.script.fileSets.map(set => t(`script.${set}`)).join(" / ")}</dd></div>
        <div><dt>{t("script.limit")}</dt><dd>{task.script.minKiB}–{task.script.maxKiB} KiB</dd></div>
        <div><dt>{t("script.digest")}</dt><dd><code data-script-digest={task.script.scriptDigest}>{task.script.scriptDigest}</code></dd></div>
      </>}
      <div><dt>{t(task.input === "RELEASE_PLAN" ? "permissions" : task.id === "SOURCE_FILE_SIZE" ? "script.declared" : "activationAction")}</dt>
        <dd>{task.requiredActions.map(action => <code key={action}>{action}</code>)}</dd></div>
      <div><dt>{t("definitionDigest")}</dt><dd><code data-definition-digest={task.definitionDigest}>{task.definitionDigest}</code></dd></div>
    </dl>
    {task.input === "CHANGE" ? <>
      {!resolved && <p className={styles.hint}>{t("checkoutHint")}</p>}
      <dl className={styles.facts}>
        {!resolved && task.modes.map(mode => <div key={mode}><dt>{t(mode)}</dt><dd>{t(`modes.${mode}`)}</dd></div>)}
        <div><dt>{t("timeout")}</dt><dd>{t("checkoutTimeout", { seconds: task.timeoutSeconds })}</dd></div>
      </dl>
    </> : task.input === "SOURCE_SNAPSHOT" ? <>
      {!resolved && task.execution === "FIXED_PIPELINE" && <p className={styles.hint}>{t("pipelineHint")}</p>}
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
