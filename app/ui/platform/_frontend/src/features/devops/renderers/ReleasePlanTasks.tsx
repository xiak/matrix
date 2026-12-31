"use client";

import { useMemo, useState, type RefObject } from "react";
import { useTranslations } from "next-intl";
import { RefreshButton, Alert, Button, Dialog, FormField, Input, NativeSelect, Spinner } from "@ui/xiak";
import { planNodes, type Graph } from "../domain/releaseGraph";
import { samePin, teamPin, validReason, type TeamPin } from "../domain/teamTask";
import type { DeliveryRoutes } from "../repositories/delivery";
import { teamClient } from "../repositories/teamTasks";
import { InventoryRule } from "./ReleaseInventory";
import { useProjectRead } from "./useProjectRead";
import styles from "./ReleaseComposer.module.css";

type Scope = { tenant: string; project: string; credential: string; routes: DeliveryRoutes; onExpired(): void };

// Only editors and armed flows need today's versions. History and frozen batches stand on their own.
export function usePlanTasks(graph: Graph | undefined, { tenant, project, credential, routes, onExpired }: Scope) {
  const [revision, reload] = useState(0);
  const [choosing, setChoosing] = useState(false);
  const nodes = graph ? planNodes(graph) : [];
  const enabled = !!graph?.planRequired && (nodes.length > 0 || choosing);
  const list = useMemo(() => enabled ? teamClient(routes, tenant, project, credential).list : undefined,
    [enabled, routes, tenant, project, credential]);
  const result = useProjectRead(list, onExpired, undefined, 0, revision);
  const active = result?.data?.flatMap(t => t.active ? [{ ...teamPin(t.active), name: t.name,
    minimumPipelines: t.active.minimumPipelines }] : []);
  const count = new Set(graph?.nodes.flatMap(n => n.pipelineId ? [n.pipelineId] : [])).size;
  const current = nodes.flatMap(n => active?.find(a => a.id === n.task.id) ?? []);
  const changed = current.some((a, i) => !samePin(a, nodes[i]?.task));
  const problem = !nodes.length ? undefined : !active ? result?.error ? "readError" : "loading" :
    current.length !== nodes.length ? "inactive" : changed ? "changed" : undefined;
  const excessive = current.some(a => a.minimumPipelines > count);
  const update = problem === "changed" && !excessive && current.every((a, i) => {
    const previous = nodes[i]!.task;
    return samePin(a, previous) || a.version > previous.version;
  }) ? current.map(teamPin) : undefined;
  return { active, error: result?.error, problem, issue: problem ?? (excessive ? "excessive" : undefined),
    update, excessive, setChoosing, refresh: () => reload(value => value + 1) } as const;
}
export type PlanTasks = ReturnType<typeof usePlanTasks>;

export function TaskWarning({ tasks, armed = false }: { tasks: PlanTasks; armed?: boolean }) {
  const t = useTranslations("ReleaseFlow.tasks");
  if (!tasks.issue) return null;
  return <div className={styles.line} data-task-issue={tasks.issue}>
    <span role="status">{t(armed && tasks.issue === "changed" ? tasks.excessive ? "excessive" : "needsUpdate" : tasks.issue)}</span>
    <RefreshButton data-action="refresh-plan-tasks" label={t("refresh")} refreshing={tasks.issue === "loading"}
      onClick={tasks.refresh} />
  </div>;
}

export function TaskProof({ pin }: { pin: TeamPin }) {
  const t = useTranslations("ReleaseFlow.tasks");
  const market = useTranslations("TaskMarket");
  return <details className={styles.proof}>
    <summary>{t("identity")} · v{pin.version}</summary>
    <code>{pin.id}</code><br />{market("definitionDigest")}<br /><code>{pin.definitionDigest}</code>
  </details>;
}

export function TaskSelection({ graph, tasks, compare = false }: { graph: Graph; tasks?: PlanTasks; compare?: boolean }) {
  const t = useTranslations("ReleaseFlow.tasks");
  const plans = planNodes(graph).map(({ id, task }) => {
    const active = tasks?.active?.find(a => a.id === task.id);
    const current = active && samePin(task, active);
    return <div className={styles.pinnedTask} key={id} data-pinned-task={task.id}>
      <strong><bdi>{active?.name ?? task.id}</bdi> · v{task.version}
        {compare && active && !current && <> → v{active.version}</>}</strong>
      {(current || compare) && active && <span>{t("limit", { count: active.minimumPipelines })}</span>}
      <TaskProof pin={task} />
      {compare && !current && active && <TaskProof pin={active} />}
    </div>;
  });
  return <>{plans}<InventoryRule graph={graph} /></>;
}

export function ChooseTask({ graph, tasks, replace, close, choose }: {
  graph: Graph; tasks: PlanTasks; replace?: string; close(): void; choose(pin: TeamPin): void;
}) {
  const t = useTranslations("ReleaseFlow.tasks");
  const f = useTranslations("ReleaseFlow");
  const [id, select] = useState("");
  const used = planNodes(graph);
  const options = tasks.active?.filter(a => !used.some(n => n.id !== replace && n.task.id === a.id));
  const current = used.find(n => n.id === replace)?.task;
  const selected = options?.find(a => a.id === id);
  return <Dialog open title={t(replace ? "replace" : "add")} closeLabel={f("dismiss")} onClose={close}
    headerActions={<RefreshButton data-action="reload-plan-options" label={t("refresh")} refreshing={!tasks.error && !options}
      onClick={() => { select(""); tasks.refresh(); }} />}
    footer={<>
      <Button variant="secondary" onClick={close}>{f("dismiss")}</Button>
      <Button data-confirm="add-plan-check" disabled={!selected || samePin(current, selected)} onClick={() => {
        if (selected && !samePin(current, selected)) choose(teamPin(selected));
      }}>{t(replace ? "replace" : "add")}</Button>
    </>}>
    <div className={styles.planForm}>
      {current && <TaskProof pin={current} />}
      {tasks.error ? <Alert status="warning">{t("readError")}</Alert> : !options ? <Spinner /> : !options.length ?
        <p role="status">{t("empty")}</p> :
        <FormField label={t("active")}>
          <NativeSelect name="plan-check-task" value={id} onChange={e => select(e.currentTarget.value)}>
            <option value="">{t("choose")}</option>
            {options.map(a => <option key={a.id} value={a.id}>{a.name} · v{a.version}</option>)}
          </NativeSelect>
        </FormField>}
      {selected && <div className={styles.pinnedTask}>
        <strong><bdi>{selected.name}</bdi> · v{selected.version}</strong>
        <span>{t("limit", { count: selected.minimumPipelines })}</span>
        <TaskProof pin={selected} />
      </div>}
      <p>{t("gate")}</p>
    </div>
  </Dialog>;
}

export function RepinTasks({ graph, tasks, project, header, close, confirm }: {
  graph: Graph; tasks: PlanTasks; project: string; header: RefObject<HTMLElement | null>; close(): void;
  confirm(pins: TeamPin[], reason: string): void;
}) {
  const f = useTranslations("ReleaseFlow");
  const t = useTranslations("ReleaseFlow.tasks");
  const [reason, setReason] = useState("");
  const note = reason.trim();
  return <Dialog open title={f("REPIN")} closeLabel={f("dismiss")} fallbackFocusRef={header} onClose={close}
    footer={<>
      <Button variant="secondary" onClick={close}>{f("dismiss")}</Button>
      {tasks.update && <Button data-confirm="REPIN" disabled={!validReason(note)}
        onClick={() => { if (tasks.update && validReason(note)) confirm(tasks.update, note); }}>{t("update")}</Button>}
    </>}>
    <div className={styles.planForm}>
      <strong>{project}</strong>
      {tasks.update ? <>
        <p>{t("impact")}</p>
        <TaskSelection graph={graph} tasks={tasks} compare />
        <FormField label={f("reason")} hint={f("reasonHint")} error={reason && !validReason(note) && f("reasonHint")}>
          <Input name="repin-reason" autoComplete="off" value={reason} required onChange={e => setReason(e.currentTarget.value)} />
        </FormField>
      </> : <p role="status">{t(tasks.excessive ? "excessive" : tasks.issue === "changed" ? "readError" : tasks.issue ?? "unchanged")}</p>}
    </div>
  </Dialog>;
}
