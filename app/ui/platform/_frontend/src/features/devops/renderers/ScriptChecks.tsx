import { useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Plus, Trash2 } from "lucide-react";
import { Badge, Button, Checkbox, FormField, Input, NativeSelect } from "@ui/xiak";
import { addScript, fileLimit, nextScript, previewWaves, removeScript, type CheckID, type PreviewNode } from "../domain/verificationPreview";
import type { ScriptTask } from "../repositories/taskCatalog";
import styles from "./VerificationGraph.module.css";

type Props = {
  task: ScriptTask; nodes: PreviewNode[]; locked: boolean;
  onChange(nodes: PreviewNode[]): void;
};

export function ScriptChecks({ task, nodes, locked, onChange }: Props) {
  const t = useTranslations("TaskMarket");
  const [selected, select] = useState<CheckID>(nodes.at(-1)!.id);
  const current = nodes.find(node => node.id === selected)!;
  const params = current.parameters;
  const available = nextScript(nodes);
  const limit = useId();
  const panel = useId();
  const choices = useRef<HTMLDivElement>(null);
  useEffect(() => {
    choices.current?.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.focus();
  }, [selected]);
  const invalid = nodes.find(node => node.parameters && !fileLimit(node.parameters.maxFileKiB, task.script));
  function replace(next: PreviewNode) {
    onChange(nodes.map(node => node.id === current.id ? next : node));
  }
  function resize(next: PreviewNode[], id: CheckID) {
    onChange(next);
    select(id);
  }
  return <div className={styles.editor} data-graph-layout="custom">
    <div className={styles.line}>
      <Badge status="info">{t("script.reviewed")}</Badge><span className={styles.hint}>{t("script.boundary")}</span>
    </div>
    <div ref={choices} className={styles.line} role="group" aria-label={t("script.nodes")}>
      {nodes.map(node => <Button variant="secondary" size="small" key={node.id} data-select-node={node.id}
        aria-pressed={node.id === current.id} aria-controls={panel} onClick={() => select(node.id)}>
        {node.id}
      </Button>)}
      <Button data-action="add-script" size="small" variant="secondary" disabled={locked || !available}
        onClick={() => available && resize(addScript(nodes, available), available)}>
        <Plus size={16} aria-hidden />{t("script.add")}
      </Button>
    </div>
    <div id={panel} className={styles.config} data-graph-node={current.id} data-script-node={params && current.id}>
      <div className={styles.instance}>
        <strong>{t(`names.${params ? task.id : current.id}`)} · <bdi>{current.id}</bdi></strong>
        {params && <Button data-action="remove-script" size="small" variant="ghost" disabled={locked}
          title={t("script.remove")} aria-label={t("script.remove") + " " + current.id} iconOnly
          onClick={() => {
            const next = removeScript(nodes, current.id);
            resize(next, next.at(-1)!.id);
          }}><Trash2 size={16} aria-hidden /></Button>}
      </div>
      {params && <>
        <div className={styles.params}>
          <FormField label={t("script.fileSet")}>
            <NativeSelect name="script-scope" value={params.fileSet} disabled={locked}
              onChange={e => {
                const fileSet = e.currentTarget.value;
                if (fileSet === "ALL" || fileSet === "GO") replace({ ...current, parameters: { ...params, fileSet } });
              }}>
              {task.script.fileSets.map(set => <option key={set} value={set}>{t(`script.${set}`)}</option>)}
            </NativeSelect>
          </FormField>
          <FormField label={t("script.limit") + " (KiB)"} id={limit}
            hint={task.script.minKiB + "–" + task.script.maxKiB}>
            <Input id={limit} name="max-file-kib" inputMode="numeric" autoComplete="off" required disabled={locked}
              value={params.maxFileKiB} invalid={!fileLimit(params.maxFileKiB, task.script)}
              onChange={e => replace({ ...current, parameters: { ...params, maxFileKiB: e.currentTarget.value } })} />
          </FormField>
        </div>
        <p className={styles.hint}>{t(params.fileSet === "GO" ? "script.rules" : "script.allRule")}</p>
      </>}
      <fieldset className={styles.needs}>
        <legend>{t("script.needs")}</legend>
        <div className={styles.line}>
          {nodes.filter(node => node.id !== current.id).map(({ id }) =>
            <Checkbox key={id} name="node-needs" value={id} disabled={locked} checked={current.needs.includes(id)}
              onChange={e => replace({ ...current, needs: nodes.map(node => node.id)
                .filter(key => key === id ? e.currentTarget.checked : current.needs.includes(key)) })}>{id}</Checkbox>)}
        </div>
        <p className={styles.hint}>{t("script.shared")}</p>
      </fieldset>
    </div>
    {invalid && <span role="alert" data-graph-error="limit">{invalid.id} · {t("script.invalid")}</span>}
    {!previewWaves(nodes) && <span role="alert" data-graph-error="cycle">{t("script.cycle")}</span>}
  </div>;
}
