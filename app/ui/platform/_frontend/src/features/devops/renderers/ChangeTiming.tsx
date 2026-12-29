"use client";

import { useCallback, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import type { TimingReference, DeliveryRoutes } from "../repositories/delivery";
import { changeTiming, type ChangeTiming, type CheckSnapshot } from "../repositories/changeTiming";
import { useProjectRead } from "./useProjectRead";
import styles from "./ChangeTiming.module.css";

export const duration = (us: number) => {
  if (us < 1000) return us + " µs";
  if (us < 1_000_000) return us / 1000 + " ms";
  const minutes = Math.floor(us / 60_000_000);
  const seconds = (us % 60_000_000) / 1_000_000;
  return (minutes ? minutes + " min " : "") + seconds + " s";
};

function TimeRange({ startedAt, completedAt }: Pick<ChangeTiming, "startedAt" | "completedAt">) {
  return <div className={styles.range}>
    <time dateTime={startedAt}>{startedAt.slice(0, -1).replace("T", " ")} UTC</time>
    {completedAt && <time dateTime={completedAt}>– {completedAt.slice(0, -1).replace("T", " ")} UTC</time>}
  </div>;
}

const resultTones = { PASSED: "success", FAILED: "danger", CANCELLED: "warning", NOT_RUN: "neutral" } as const;

function CheckoutResult({ task }: { task: ChangeTiming["tasks"][number] }) {
  const t = useTranslations("ChangeTiming");
  const market = useTranslations("TaskMarket");
  const { checkout, snapshot } = task;
  if (!checkout || !snapshot) return <p>{t(task.completedAt ? "missingSnapshot" : "pendingSnapshot")}</p>;
  return <div data-checkout-receipt={checkout.mode}>
    <div className={styles.line}><strong>{market(checkout.mode)}</strong><code>{checkout.id}@{checkout.version}</code></div>
    <dl className={styles.steps}>
      {(["headCommit", "trustedBaseCommit", "mergeBase", "archiveDigest"] as const).map(key => {
        const value = snapshot[key];
        return value && <div key={key} className={styles.line}>
          <dt>{t(key)}</dt><dd><Table.Identifier value={value} /></dd>
        </div>;
      })}
    </dl>
    <dl className={styles.totals}>
      <div><dt>{t("archiveBytes")}</dt><dd>{snapshot.archiveBytes} B</dd></div>
      <div><dt>{t("expandedBytes")}</dt><dd>{snapshot.expandedBytes} B</dd></div>
      <div><dt>{t("pathCount")}</dt><dd>{snapshot.pathCount}</dd></div>
    </dl>
  </div>;
}

function VerificationResults({ task }: { task: ChangeTiming["tasks"][number] }) {
  const t = useTranslations("ChangeTiming");
  const name = useTranslations("TaskMarket.names");
  const { verification: receipt, nodeTimings } = task;
  const dependency = receipt?.waves && (receipt.waves.length === 1 ? "independent" : "sequential");
  const kinds = ["GO_TEST", "GO_VET"] as const;
  const order = receipt?.waves?.[0][0] === "GO_VET" ? [...kinds].reverse() : kinds;
  return <>
    {!receipt && <p>{t(task.completedAt ? "missingSteps" : "pendingSteps")}</p>}
    {dependency && <p data-check-dependency={dependency}>{t(dependency)}</p>}
    {(receipt || nodeTimings) && <dl className={styles.steps} aria-label={t("steps")} data-verification-result={receipt?.conclusion}>
      {order.map(kind => {
        const step = receipt?.steps.find(item => item.kind === kind);
        const node = nodeTimings?.[kind];
        if (!step && !node) return null;
        return <div className={styles.line} key={kind} data-check-step={step?.kind} data-result={step?.conclusion}>
          <dt>{name(kind)}</dt>
          {step && <dd><Badge status={resultTones[step.conclusion]}>{t(`result.${step.conclusion}`)}</Badge></dd>}
          {node ? <dd className={styles.interval} data-node-timing={kind}>
            <span>{node.elapsedUs === undefined ? t(task.completedAt ? "unconfirmed" : "awaitingNode") :
              <>{t("nodeSpan")} <strong>{duration(node.elapsedUs)}</strong></>}</span>
            <TimeRange startedAt={node.reservedAt} completedAt={node.settledAt} />
          </dd> : dependency && step?.conclusion !== "NOT_RUN" && <dd className={styles.interval}>{t("missingNodeTime")}</dd>}
        </div>;
      })}
    </dl>}
  </>;
}

function Summary({ timing }: { timing: ChangeTiming }) {
  const t = useTranslations("ChangeTiming");
  const { coverage, tasks, firstClaimUs, elapsedUs, taskUs, gapUs } = timing;
  return <>
    <section>
      <div className={styles.line}>
        <h3>{t("span")}{elapsedUs !== undefined && <strong> · {duration(elapsedUs)}</strong>}</h3>
        <Badge status={coverage === "OPEN" ? "info" : coverage === "COMPLETE" ? "neutral" : "warning"}>
          {t(`coverage.${coverage}`)}
        </Badge>
      </div>
      <TimeRange {...timing} />
      {firstClaimUs !== undefined && <dl className={styles.totals}>
        <div><dt>{t("first")}</dt><dd>{duration(firstClaimUs)}</dd></div>
        {taskUs !== undefined && <div><dt>{t("tasks")}</dt><dd>{duration(taskUs)}</dd></div>}
        {gapUs !== undefined && <div><dt>{t("gaps")}</dt><dd>{duration(gapUs)}</dd></div>}
      </dl>}
      <p>{t(`note.${coverage}`)}</p>
    </section>
    {tasks.length > 0 && <section>
      <h3>{t("attempts", { count: tasks.length })}</h3>
      <p>{t("scope")}</p>
      <ol>{tasks.map(task => <li data-timing-stage={task.stage} data-attempt={task.attempt}
        key={task.stage + task.attempt}>
        <details>
          <summary>
            <span className={styles.line}>
              <span>{t(`stage.${task.stage}`)} · {t("attempt", { attempt: task.attempt })}
                {task.reclaimed && <> <Badge status="warning">{t("reclaimed")}</Badge></>}</span>
              <strong>{task.elapsedUs === undefined ? t("unfinished") : duration(task.elapsedUs)}</strong>
            </span>
          </summary>
          <TimeRange {...task} />
          {task.stage === "FETCH" && <CheckoutResult task={task} />}
          {task.stage === "VERIFY" && <VerificationResults task={task} />}
          {task.reclaimed && <p>{t("recovery")}</p>}
        </details>
      </li>)}</ol>
    </section>}
  </>;
}

export function ChangeTimingDialog({ routes, credential, evidence, expected, onExpired, close, invalidate }: {
  routes: DeliveryRoutes; credential: string; evidence: TimingReference; expected?: CheckSnapshot; onExpired(): void; close(): void;
  invalidate(error: "denied" | "changed" | "missing"): void;
}) {
  const t = useTranslations("ChangeTiming");
  const [revision, refresh] = useState(0);
  const read = useCallback((signal: AbortSignal) => changeTiming(routes, credential, evidence, signal, expected),
    [routes, credential, evidence, expected]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error && error !== "unavailable") invalidate(error);
  }, 0, revision);
  const timing = result?.data;
  return <div className={styles.dialog}><Dialog open onClose={close} title={t("title")} closeLabel={t("close")}
    headerActions={<Button variant="ghost" iconOnly data-action="refresh-timing" aria-label={t("refresh")} title={t("refresh")}
      aria-disabled={!result} onClick={() => { if (result) refresh(v => v + 1); }}>
      {result ? <RefreshCw aria-hidden /> : <Spinner />}
    </Button>}>
    <div data-change-timing={result?.error ?? (timing ? "ready" : "loading")} data-coverage={timing?.coverage}
      className={styles.panel} aria-busy={!result}>
      <div><strong>MR #{evidence.flow.changeNumber}</strong> · {evidence.pipelineId}</div>
      {timing ? <Summary timing={timing} /> : result?.error ? <p role="alert">{t(result.error)}</p> :
        <p role="status">{t("loading")}</p>}
    </div>
  </Dialog></div>;
}
