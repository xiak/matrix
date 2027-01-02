"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, Boxes, Workflow } from "lucide-react";
import { Alert, Badge, Button, Spinner } from "@ui/xiak";
import { workflowDifferences, type WorkflowDifference, type WorkflowGraph, type WorkflowNode } from "../domain/workflowModel";
import type { ComparisonBasis, workflowModels, WorkflowModel } from "../repositories/workflowModels";
import { UtcTimestamp } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./WorkflowModels.module.css";

type Labels = ReturnType<typeof useTranslations<"WorkflowModels">>;

// Use only the stored values. A current pipeline catalogue could resolve a
// different version or replace a historical name.
function parameters(node: WorkflowNode, t: Labels) {
  switch (node.kind) {
    case "PIPELINE": {
      const pin = node.pipelineRevision;
      return <>
        <span>{t(`option.${node.mode}`)}{node.pipelineId && <> · <code>{node.pipelineId}</code></>}</span>
        {pin ? <details><summary>{t("fixedVersion", { version: pin.revision })} · …{pin.contentDigest.slice(-10)}</summary>
          <code>{pin.id}</code><code>{pin.contentDigest}</code></details> :
          node.mode === "INVOKE" && <span>{t("diff.atStart")}</span>}
      </>;
    }
    case "CODE_REVIEW": return <span>{t("minimumReviews")} · {node.minimumReviews || t("unconfigured")}</span>;
    case "APPROVAL": return <span>{t("hours")} · {node.timeoutHours || t("unconfigured")}</span>;
    case "JIRA_TRANSITION": return <span>{t("targetStatus")} · {node.targetStatus || t("unconfigured")}</span>;
    case "JIRA_SYNC": return <span>{t(`option.${node.direction}`)}</span>;
    case "SHADOW_BRANCH": return <span>{t("base")} · {t(`option.${node.base}`)}</span>;
    case "SECURITY_CHECK": return <span>{t("reportType")} · {t(`option.${node.reportType}`)}</span>;
    default: return null;
  }
}

function Snapshot({ row, graph, title }: { row: WorkflowDifference; graph: WorkflowGraph; title: string }) {
  const t = useTranslations("WorkflowModels");
  const { fields, id, element } = row;
  const node = element === "node" ? graph.nodes.find(n => n.id === id) : undefined;
  const item = element === "node" ? node : graph.stages.find(s => s.id === id);
  const index = (node ? graph.nodes : graph.stages).findIndex(s => s.id === id);
  const layout = item?.layout;
  const stage = node && graph.stages.find(s => s.id === node.stageId);
  const show = (key: typeof fields[number]) => row.change !== "edited" || fields.includes(key);
  return <div className={styles.diffCell}>
    <small className={styles.mobileCaption}>{title}</small>
    {item ? <>
      <strong>{item.name || t("unconfigured")}</strong>
      {node && <>
        <span>{t(`kind.${node.kind}`)}</span>
        {show("stage") && (fields.includes("stage") || stage?.name !== node.name) &&
          <span>{t("stageName")} · {stage?.name || t("unconfigured")} ({node.stageId})</span>}
        {show("parameters") && parameters(node, t)}
        {(fields.includes("needs") || show("needs") && !!node.needs.length) &&
          <span>{t("needs")} · {node.needs.map(key => (graph.nodes.find(n => n.id === key)?.name || t("unconfigured")) +
            " (" + key + ")").join(", ") || t("diff.none")}</span>}
      </>}
      {(!node || fields.includes("order")) && <span>{t(node ? "diff.position" : "stageStep", { index: index + 1 })}</span>}
      {(fields.includes("layout") || row.change !== "edited" && layout) && <span>
        {t("diff.layout")} · {layout?.position ? "(" + layout.position.x + ", " + layout.position.y + ")" : t("diff.auto")}
        {" · "}{layout?.width || t("diff.auto")} × {layout?.height || t("diff.auto")}</span>}
    </> : <span>{t("diff.absent")}</span>}
  </div>;
}

function Version({ record, children }: { record?: WorkflowModel; children: ReactNode }) {
  const t = useTranslations("WorkflowModels");
  return <div className={styles.diffVersion}>
    <strong>{children}</strong>
    {record && <details>
      <summary>{t("record")} {record.revision}</summary>
      <UtcTimestamp value={record.recordedAt} precision="minute" />
      <span>{t("diff.actor")}</span><code>{record.actorId}</code>
      <span>{t("diff.digest")}</span><code>{record.digest}</code>
    </details>}
  </div>;
}

export function WorkflowComparison({ api, selected, draft, onExpired, onBack, onRestricted }: {
  api: ReturnType<typeof workflowModels>; selected: WorkflowModel; draft?: WorkflowGraph;
  onExpired(): void; onBack(): void; onRestricted(): void;
}) {
  const t = useTranslations("WorkflowModels");
  const active = selected.action === "SAVE" ? selected.active?.version : undefined;
  const [basis, choose] = useState<ComparisonBasis>(active ? "active" : "previous");
  const [attempt, retry] = useState(0);
  const read = useMemo(() => draft ? undefined : (signal: AbortSignal) => api.compare(selected, basis, signal),
    [api, selected, basis, draft]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error && error !== "unavailable") onRestricted();
  }, 0, attempt);
  const before = draft ? selected : result?.data;
  const after = draft ?? selected.graph;
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => { title.current?.focus(); }, [attempt]);
  const changes = before ? workflowDifferences(before.graph, after) : [];
  const from = before && "v" + before.version + " · " + t(before.action);
  const to = draft ? t("unsaved") : "v" + selected.version + " · " + t(selected.action);
  return <section className={styles.comparison} data-workflow-comparison={draft ? "draft" : basis}
    onKeyDown={e => { if (e.key === "Escape" && !e.defaultPrevented) { e.stopPropagation(); onBack(); } }}>
    <div className={styles.heading}>
      <h3 tabIndex={-1} ref={title}>{t(draft ? "diff.review" : "diff.title")}</h3>
      {!draft && active && active < selected.version - 1 && <div className={styles.actions} role="group" aria-label={t("diff.base")}>
        {(["active", "previous"] as const).map(key => <Button key={key} variant={basis === key ? "secondary" : "ghost"} size="small"
          aria-pressed={key === basis} data-diff-basis={key} onClick={() => choose(key)}>
          {t(`diff.${key}`, { version: key === "active" ? active : selected.version - 1 })}</Button>)}
      </div>}
    </div>
    {!before || !from ? result?.error ? <Alert status="warning"><span role="alert">
      {t(result.error === "unavailable" ? "diff.unavailable" : "diff.denied")}</span>
      {result.error === "unavailable" && <Button size="small" variant="secondary" data-action="retry-comparison"
        onClick={() => retry(x => x + 1)}>{t("refresh")}</Button>}</Alert> : <Spinner /> :
      <>
        <div className={styles.diffHeader}>
          <div className={styles.diffCounts} role="status">
            {(["node", "stage"] as const).map(key => {
              const count = changes.filter(row => row.element === key).length;
              return count ? <span key={key}>{t(`diff.${key}Count`, { count })}</span> : null;
            })}
          </div>
          <Version record={before}>{from}</Version>
          <ArrowRight aria-hidden size={16} />
          <Version record={draft ? undefined : selected}>{to}</Version>
        </div>
        {!changes.length && <p>{t("diff.identical")}</p>}
        {changes.map(row => {
          const Icon = row.element === "node" ? Workflow : Boxes;
          return <div key={row.element + row.id} className={styles.diffRow} data-difference={row.change}
            data-workflow-element={row.element + "-" + row.id}>
            <div className={styles.diffLabel}>
              <Badge status={row.change === "added" ? "success" : row.change === "removed" ? "danger" : "info"}>{t(`diff.${row.change}`)}</Badge>
              <span><Icon aria-hidden size={14} />{t(row.element === "node" ? "diff.node" : "stageName")} · {row.id}</span>
              {!!row.fields.length && <small>{row.fields.map(key => t(`diff.${key}`)).join(" · ")}</small>}
            </div>
            <Snapshot row={row} title={from} graph={before.graph} />
            <Snapshot row={row} title={to} graph={after} />
          </div>;
        })}
      </>}
  </section>;
}
