"use client";

import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import * as Popper from "@radix-ui/react-popper";
import { useTranslations } from "next-intl";
import { localeMessages } from "@/i18n/LocaleProvider";
import { ArrowLeftRight, ArrowRightFromLine, Blocks, Copy, GitBranch, GitMerge, GitPullRequest, GitPullRequestArrow,
  ChevronLeft, ChevronRight, Minus, Plus, ShieldCheck, ShieldQuestion, SlidersHorizontal, Trash2, UserRoundCheck, Workflow, type LucideIcon } from "lucide-react";
import { Alert, Badge, Button, Dialog, FormField, Input, Select, type SelectOption, PageHeader, SearchInput, Spinner, Table,
  popoverSurface, usePopover, type ActionMenuItem } from "@ui/xiak";
import { eventNode, type InvocationTarget, groups, nodeCodes, validName, type NodeKind, type WorkflowNode } from "../domain/workflowModel";
import { workflowModels, type Invocation, type SharedInvocation, type Option } from "../repositories/workflowModels";
import type { DeliveryRoutes } from "../repositories/delivery";
import { runMarkers } from "./DeliveryWorkbench";
import WorkflowInstances from "./WorkflowInstances";
import { UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import market from "./TaskMarket.module.css";
import type { ResourceChoice } from "../repositories/provisioning";
import styles from "./WorkflowModels.module.css";

const icons = {
  PIPELINE: Workflow, CODE_REVIEW: GitPullRequest, APPROVAL: UserRoundCheck, SECURITY_CHECK: ShieldQuestion,
  SOURCE_CHECK: GitPullRequestArrow, EXECUTION_ORIGIN: ShieldCheck, JOINT_TEST: Blocks, JOIN: GitMerge,
  JIRA_SYNC: ArrowLeftRight, JIRA_TRANSITION: ArrowRightFromLine, SHADOW_BRANCH: GitBranch
};
export function NodeIcon({ kind }: { kind: NodeKind }) {
  const Icon = icons[kind];
  return <span className={styles.glyph} data-kind={kind}><Icon aria-hidden /></span>;
}
// Search vocabulary is shared across locales, including the names used by repository providers.
const aliases: Record<NodeKind, string> = {
  PIPELINE: "CI CD 流水线 核对 调用 执行 observe invoke build test verification",
  SOURCE_CHECK: "MR merge trial 试合核对 源码 合并 仓库 分支",
  SHADOW_BRANCH: "shadow branch 影子分支 隔离 来源 目标 source target",
  JOINT_TEST: "跨仓联测 联调 集成测试 joint integration test repositories",
  CODE_REVIEW: "MR CR PR code review 代码评审 人工 审查",
  APPROVAL: "approval human 人工审批 批准 审核 等待 超时",
  SECURITY_CHECK: "security check dependency risk static analysis 安全检查 报告 依赖风险 静态分析",
  EXECUTION_ORIGIN: "execution origin signed source provenance 执行来源 供应链 验签 签名",
  JIRA_SYNC: "jira sync pull push issue 需求同步 同步需求 导入 工单 推送",
  JIRA_TRANSITION: "jira transition change status issue 状态流转 扭转状态 更新状态 工单",
  JOIN: "join all parallel branches 汇合 全部汇合 并行 等待 分支"
};

function searchNodes(query: string, t: ReturnType<typeof useTranslations<"WorkflowModels">>) {
  const terms = query.trim().toLowerCase().split(/\s+/);
  return groups.flatMap<NodeKind>(group => group.kinds).filter(kind => {
    const text = [nodeCodes[kind], kind, aliases[kind], t(`inputs.${kind}`), t(`outputs.${kind}`),
      ...Object.values(localeMessages).flatMap(({ WorkflowModels: messages }) => [messages.kind[kind], messages.use[kind]])
    ].join(" ").toLowerCase();
    return terms.every(word => text.includes(word));
  });
}

function NodeListing({ kind, withPorts = false }: { kind: NodeKind; withPorts?: boolean }) {
  const t = useTranslations("WorkflowModels");
  return <>
    <NodeIcon kind={kind} />
    <span className={styles.copy}>
      <strong>{t(`kind.${kind}`)}</strong>
      <span className={styles.usage}>{t(`use.${kind}`)}</span>
      {withPorts && <span className={styles.ports}>
        <span>{t("input")} · {t(`inputs.${kind}`)}</span>
        <span>{t("output")} · {t(`outputs.${kind}`)}</span>
      </span>}
      <small className={styles.caption}><span data-code={nodeCodes[kind]}>{nodeCodes[kind]}</span> · v1 <span>{t(eventNode(kind) ? "conditional" : "only")}</span></small>
    </span>
  </>;
}

function findTargets(rows: InvocationTarget[], query: string) {
  const terms = query.trim().toLowerCase().split(/\s+/);
  return rows.filter(({ name, pipelineId, pipelineRevision: version }) => {
    const text = [name, pipelineId, "v" + version.revision, version.id, version.contentDigest].join(" ").toLowerCase();
    return terms.every(term => text.includes(term));
  });
}

function SharedListing({ target }: { target: InvocationTarget }) {
  const t = useTranslations("WorkflowModels");
  return <>
    <NodeIcon kind="PIPELINE" />
    <span className={styles.copy}>
      <strong>{target.name}</strong>
      <span className={styles.usage}>{target.pipelineId}</span>
      <small className={styles.caption}>{t("fixedVersion", { version: target.pipelineRevision.revision })} · {target.pipelineRevision.contentDigest.slice(7, 19)}</small>
    </span>
  </>;
}

export type CanvasPoint = { x: number; y: number; trigger: HTMLElement };

// Coordinates are in the browser viewport, outside the canvas pan/zoom transform.
function CanvasPopup({ point, label, close, menu, children }: {
  point: CanvasPoint; label: string; close(): void; menu?: boolean; children: ReactNode;
}) {
  const root = useRef<HTMLDivElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [align, setAlign] = useState<"start" | "end">("start");
  const anchor = useMemo(() => ({ current: { getBoundingClientRect: () => new DOMRect(point.x, point.y, 0, 0) } }), [point]);
  useLayoutEffect(() => {
    const position = () => setAlign(point.x + panel.current!.offsetWidth + 8 > window.innerWidth ? "end" : "start");
    position();
    window.addEventListener("resize", position);
    return () => window.removeEventListener("resize", position);
  }, [point]);
  usePopover(true, root, reason => {
    close();
    if (reason === "escape") point.trigger.focus({ preventScroll: true });
  });
  useEffect(() => {
    if (menu) panel.current?.focus({ preventScroll: true });
  }, [menu, point]);
  return createPortal(<div ref={root} data-popover-root="">
    <Popper.Root>
      <Popper.Anchor virtualRef={anchor} />
      <Popper.Content ref={panel} className={popoverSurface + " " + styles.popup} role={menu ? "menu" : "dialog"}
        tabIndex={-1} aria-label={label} side="bottom" align={align} collisionPadding={8} sideOffset={3}
        data-canvas-popup={menu ? "node" : "library"} onContextMenu={e => {
          if (!(e.target as Element).closest("input,textarea")) e.preventDefault();
        }}
        onKeyDown={e => {
          if (!menu || !["ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) return;
          const items = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>("button:enabled"));
          const i = items.indexOf(e.target as HTMLButtonElement);
          const last = items.length - 1;
          e.preventDefault();
          items[e.key === "Home" ? 0 : e.key === "End" ? last : e.key === "ArrowUp" ?
            i <= 0 ? last : i - 1 : i === last ? 0 : i + 1]?.focus();
        }}>{children}</Popper.Content>
    </Popper.Root>
  </div>, point.trigger.ownerDocument.body);
}

const actionIcons: Record<string, LucideIcon> = { configure: SlidersHorizontal, after: Plus, duplicate: Copy, remove: Trash2 };
export function NodeActions({ point, commands, close }: {
  point: CanvasPoint; commands: { label: string; actions: ActionMenuItem[] }; close(): void;
}) {
  return <CanvasPopup point={point} label={commands.label} menu close={close}>
    {commands.actions.map(action => {
      const Icon = actionIcons[action.id]!;
      return <Button key={action.id} variant="ghost" tabIndex={-1} role="menuitem"
        data-node-action={action.id} disabled={action.disabled} onClick={() => {
          close();
          point.trigger.focus({ preventScroll: true });
          action.onSelect();
        }}><Icon aria-hidden />{action.label}</Button>;
    })}
  </CanvasPopup>;
}

export function NodeLibrary({ destination, targets, point, close, choose }: {
  destination: string; point?: CanvasPoint; close(): void; targets: InvocationTarget[]; choose(kind: NodeKind, target?: InvocationTarget): void;
}) {
  const t = useTranslations("WorkflowModels");
  const c = useTranslations("Collection");
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  const [query, search] = useState("");
  const [index, move] = useState(0);
  const builtins = searchNodes(query, t);
  const shared = findTargets(targets, query);
  const options = [...builtins, ...shared.map(row => "pin-" + row.pipelineId)];
  const active = options[index];
  useEffect(() => { input.current?.focus({ preventScroll: true }); }, []);
  useEffect(() => {
    if (active) document.getElementById(listId + active)?.scrollIntoView?.({ block: "nearest" });
  }, [active, listId]);
  function update(value: string) { search(value); move(0); }
  const content = <div className={styles.library} onKeyDown={e => {
      if (e.nativeEvent.isComposing) return;
      if (e.key === "Escape") { e.preventDefault(); close(); point?.trigger.focus({ preventScroll: true }); }
      if (options.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
        e.preventDefault();
        input.current?.focus();
        move((index + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length);
      }
      if (e.target === input.current && e.key === "Enter" && active) {
        e.preventDefault();
        const target = shared[index - builtins.length];
        if (target) choose("PIPELINE", target);
        else if (builtins[index]) choose(builtins[index]);
      }
    }}>
      <SearchInput ref={input} role="combobox" name="node-search" autoComplete="off" value={query}
        aria-label={t("findNode")} placeholder={t("findNode")} onChange={e => update(e.currentTarget.value)}
        aria-expanded aria-controls={listId} aria-activedescendant={active ? listId + active : undefined}
        clearAction={{ label: c("clearSearch"), onClear: () => update("") }}
        onKeyDown={e => { if (e.key === "Escape" && !e.nativeEvent.isComposing) e.preventDefault(); }} />
      <div className={styles.destination}><span>{destination}</span><small>{t("design")}</small></div>
      <div className={styles.options} id={listId} role="listbox" aria-label={t("newNode")}>
        {groups.map(group => {
          const matches = builtins.filter(kind => group.kinds.some(key => key === kind));
          if (!matches.length) return null;
          return <div key={group.name} role="group" aria-label={t(`group.${group.name}`)}>
            <small>{t(`group.${group.name}`)}</small>
            {matches.map(kind => <Button key={kind} variant="ghost" role="option" tabIndex={-1} id={listId + kind}
                data-model-kind={kind} aria-selected={kind === active} onClick={() => choose(kind)}>
                <NodeListing kind={kind} />
              </Button>)}
          </div>;
        })}
        {shared.length > 0 && <div role="group" aria-label={t("sharedPipelines")}>
          <small>{t("sharedPipelines")}</small>
          {shared.map(row => <Button variant="ghost" key={row.pipelineId} role="option" tabIndex={-1}
            id={listId + "pin-" + row.pipelineId} data-shared-node={row.pipelineId} aria-selected={active === "pin-" + row.pipelineId}
            onClick={() => choose("PIPELINE", row)}><SharedListing target={row} /></Button>)}
        </div>}
      </div>
      {!active && <div role="status">{c("noMatchingItems")} <Button variant="ghost" onClick={() => {
        update(""); input.current?.focus();
      }}>{c("clearSearch")}</Button></div>}
    </div>;
  return point ? <CanvasPopup point={point} label={t("newNode")} close={close}>{content}</CanvasPopup> :
    <Dialog open title={t("newNode")} closeLabel={t("close")} onClose={close}>{content}</Dialog>;
}

function SharedPipeline({ target, api, onExpired, close, create, inspect, returnTo }: {
  inspect(call: Invocation): void; returnTo?: string;
  target: InvocationTarget; api: ReturnType<typeof workflowModels>; onExpired(): void; close(): void; create?: () => void;
}) {
  const t = useTranslations("WorkflowModels");
  const calls = useMemo(() => (signal: AbortSignal) => api.invocations(target, signal), [api, target]);
  const history = useProjectRead(calls, onExpired);
  const origin = useRef<HTMLButtonElement>(null);
  const markers = runMarkers(history?.data ?? [], row => row.mergeRequest);
  useEffect(() => {
    if (history?.data && origin.current) {
      origin.current.focus({ preventScroll: true });
      origin.current.scrollIntoView?.({ block: "nearest" });
    }
  }, [history?.data]);
  return <Dialog open title={t("sharedPipelines")} closeLabel={t("close")} onClose={close}
      footer={create && <Button data-action="create-with-pipeline" disabled={!history?.data} onClick={create}>{t("usePipeline")}</Button>}>
      <div className={styles.library} data-shared-detail={target.pipelineId}>
        <div className={styles.hero}><SharedListing target={target} /></div>
        <span>{t("sharedExplanation")}</span>
        <details className={styles.receipt}>
          <summary>{t("nodeSpec")}</summary>
          <dl className={styles.params}>
            <div><dt>{t("input")}</dt><dd>{t("inputs.PIPELINE")}</dd></div>
            <div><dt>{t("output")}</dt><dd>{t("outputs.PIPELINE")}</dd></div>
            <div><dt>{t("revisionId")}</dt><dd><Table.Identifier value={target.pipelineRevision.id} /></dd></div>
            <div><dt>{t("contentHash")}</dt><dd><Table.Identifier value={target.pipelineRevision.contentDigest} /></dd></div>
          </dl>
        </details>
        <strong>{t("recentInvocations")}</strong>
        {!history ? <Spinner /> : history.error ? <Alert status="warning">{t("historyUnavailable")}</Alert> :
          !history.data.length ? <span>{t("noInvocations")}</span> : history.data.map(row => {
            const ref = row.playback;
            const marker = markers.get(row.runId);
            return <div key={row.runId} className={styles.example} data-invocation={row.runId}>
              <div className={market.line}>
                <strong>MR !{row.mergeRequest}</strong>
                <Badge status={row.state === "SUCCEEDED" ? "success" : row.state === "FAILED" ? "danger" : "neutral"}>
                  {t(`invocationState.${row.state}`)}
                </Badge>
                <small className={market.line}>
                  <code>{row.headCommit.slice(0, 10)}</code>
                  <UtcTimestamp value={row.startedAt} precision="minute" />
                </small>
              </div>
              <div className={market.line}>
                <strong>{ref ? ref.workflowName : t("workflowCall")} v{row.workflowVersion}</strong>
                <small className={market.line}>
                  {ref ? ref.nodeName : row.nodeId}
                  {marker && <code>{marker}</code>}
                </small>
              </div>
              <div className={styles.callTools}>
                <details className={styles.receipt}>
                  <summary>{t("callIds")}</summary>
                  <dl className={styles.params}>
                    <div><dt>{t("workflowCall")} v{row.workflowVersion} · {row.nodeId}</dt><dd><Table.Identifier value={row.workflowId} /></dd></div>
                    <div><dt>{t("flowExecution")}</dt><dd><Table.Identifier value={row.instanceId} /></dd></div>
                    <div><dt>{t("pipelineExecution")}</dt><dd><Table.Identifier value={row.runId} /></dd></div>
                    <div><dt>{t("changeCommit")}</dt><dd><Table.Identifier value={row.headCommit} /></dd></div>
                  </dl>
                </details>
                {ref && <Button ref={returnTo === row.runId ? origin : undefined} data-action="open-invocation" size="small" variant="ghost"
                  aria-label={[t("openCall"), ref.workflowName, ref.nodeName, "MR !" + row.mergeRequest, marker].filter(Boolean).join(" · ")}
                  onClick={() => inspect(row)}><Workflow aria-hidden />{t("openCall")}</Button>}
              </div>
            </div>;
          })}
      </div>
    </Dialog>;
}

export function NodeMarket({ subjectId, salesClosed, canModel, project, tenant, routes, credential, onExpired, onBack, onModel, backLabel }: {
  backLabel?: string; canModel: boolean; subjectId?: string; salesClosed?: boolean;
  project: ResourceChoice; tenant: string; routes: DeliveryRoutes; credential: string;
  onExpired(): void; onBack(): void; onModel(target?: InvocationTarget): void;
}) {
  const t = useTranslations("WorkflowModels");
  const { search, empty } = useDirectorySearch("market-node-search", t("findNode"));
  const [revision, refresh] = useState(0);
  const [kind, inspect] = useState<NodeKind>();
  const [selected, openTarget] = useState<{ target: InvocationTarget; returnTo?: string }>();
  const [caller, visit] = useState<SharedInvocation>();
  const trigger = useRef<HTMLButtonElement>(null);
  const api = useMemo(() => workflowModels(tenant, project.id, credential, routes),
    [tenant, project.id, credential, routes]);
  const result = useProjectRead(api.catalog, onExpired, undefined, 0, revision);
  const visible = searchNodes(search.value, t);
  const item = result?.data?.items.find(row => row.kind === kind);
  const targets = findTargets(result?.data?.pipelines ?? [], search.value);
  const target = targets.find(row => row === selected?.target);
  if (target && caller?.target === target) return <WorkflowInstances {...{ subjectId, salesClosed, project, tenant, routes, credential, onExpired }}
    fromInvocation={caller} backLabel={t("backCalls")} onBack={() => {
      openTarget({ target, returnTo: caller.call.runId });
      visit(undefined);
    }} />;
  return <section className={market.workspace} data-node-market={project.id}>
    <PageHeader title={t("market")} context={project.name} search={{ ...search, disabled: !result }}
      back={{ label: backLabel ?? t("backMarket"), onClick: onBack }}
      refresh={{ action: "refresh-nodes", label: t("refresh"), refreshing: !result,
        onClick: () => { inspect(undefined); openTarget(undefined); refresh(n => n + 1); } }}
      actions={<Button variant="secondary" data-action="go-modeling" onClick={() => onModel()}>{t("go")}</Button>} />
    {!result ? <Spinner /> : result.error ? <Alert status="warning">{t("catalogError")}</Alert> :
      !visible.length && !targets.length ? <div role="status">{empty.title} {empty.action}</div> : <>
        <div className={market.line}><Badge status="info">{t("official")}</Badge>{t("catalogScope")}</div>
        {targets.length > 0 && <section className={market.group}>
          <div className={market.line}><h3>{t("sharedPipelines")}</h3></div>
          <div className={styles.products}>{targets.map(row =>
            <Button className={styles.product} variant="ghost" key={row.pipelineId} aria-haspopup="dialog"
              data-shared-pipeline={row.pipelineId} ref={target === row ? trigger : undefined}
              onClick={() => openTarget({ target: row })}>
              <SharedListing target={row} />
            </Button>)}</div>
        </section>}
        {groups.map(group => {
          const matches = visible.filter(id => group.kinds.some(key => key === id));
          return matches.length > 0 && <section className={market.group} key={group.name}>
            <div className={market.line}><h3>{t(`group.${group.name}`)}</h3></div>
            <div className={styles.products}>{matches.map(id =>
              <Button className={styles.product} variant="ghost" key={id} aria-haspopup="dialog"
                data-market-node={id} onClick={() => inspect(id)}>
                <NodeListing kind={id} withPorts />
              </Button>)}</div>
          </section>;
        })}
      </>}
    {target && <SharedPipeline target={target} api={api} onExpired={onExpired}
      inspect={call => visit({ target, call })} returnTo={selected?.returnTo}
      close={() => {
        const button = trigger.current;
        openTarget(undefined);
        requestAnimationFrame(() => button?.focus());
      }} create={canModel ? () => onModel(target) : undefined} />}
    {item && kind && <Dialog open title={t("market")} closeLabel={t("close")} onClose={() => inspect(undefined)}
      footer={<Button data-action="model-from-node" onClick={() => onModel()}>{t("go")}</Button>}>
      <div className={styles.library} data-node-detail={kind}>
        <div className={styles.hero}><NodeListing kind={kind} withPorts /></div>
        <small>{t("objects")}</small>
        <strong>{t("options")}</strong>
        {item.parameters.length ? <dl className={styles.params}>
          {item.parameters.map(p => <div key={p.name}>
            <dt>{t(p.name)}{!p.required && " · " + t("optional")}</dt>
            <dd>{p.options?.map(option => t(`option.${option}`)).join(" / ") ??
              (p.type === "PIPELINE" ? t("pipelineHint") : p.type === "INTEGER" ? p.minimum + "–" + p.maximum : t("names"))}</dd>
          </div>)}
        </dl> : <span>{t("none")}</span>}
        <div className={styles.example}><strong>{t("example")}</strong><span>{t(`examples.${kind}`)}</span></div>
      </div>
    </Dialog>}
  </section>;
}

type Translate = ReturnType<typeof useTranslations<"WorkflowModels">>;

function Step({ name, label, next, number, act }: {
  name: string; label: string; next?: boolean; number?: boolean; act?: () => void;
}) {
  const Icon = number ? next ? Plus : Minus : next ? ChevronRight : ChevronLeft;
  return <Button variant="ghost" size="small" iconOnly data-step-for={name} data-step={next ? "next" : "prev"}
    aria-label={label} title={label} disabled={!act} onClick={act}><Icon /></Button>;
}

export function ModelChoice({ name, label, value, options, disabled, change, inline, t, pipeline }: {
  name: string; label: string; value: string; options: SelectOption[]; disabled: boolean;
  change(value: string): void; inline?: boolean; t: Translate; pipeline?: boolean;
}) {
  const anchor = useRef<HTMLDivElement>(null);
  const selected = options.find(o => o.value === value);
  const filter = options.length > 6 || pipeline && options.length > 1;
  const control = <FormField label={label}>
    <Select options={options} value={value} onValueChange={change} disabled={disabled}
      name={name} data-model-field={name} aria-label={label} title={[selected?.label, selected?.description].filter(Boolean).join(" · ")}
      popupClassName={styles.choiceMenu} popupAnchor={inline ? anchor : undefined} sideOffset={2}
      filter={filter ? { label: t(pipeline ? "filterPipelines" : "filterOptions"), name: "option-search",
        clear: t("clearFilter"), empty: t("noOptions") } : undefined} />
  </FormField>;
  if (!inline) return control;
  const enabled = options.filter(o => !o.disabled);
  const index = enabled.findIndex(o => o.value === value);
  const step = (by: number) => {
    const item = enabled[(index + by + enabled.length) % enabled.length];
    return !disabled && item && item.value !== value ? () => change(item.value) : undefined;
  };
  return <div className={styles.param} ref={anchor}>
    <Step name={name} label={t("previous") + " · " + label} act={step(-1)} />
    {control}
    <Step name={name} next label={t("next") + " · " + label} act={step(1)} />
  </div>;
}

// Reject unsupported notation without normalizing it to another, valid instruction.
function CountField({ name, value, max, label, change, disabled, inline, t }: {
  name: string; value: number | string; max: number; label: string; change(next: number | string): void;
  disabled: boolean; inline?: boolean; t: Translate;
}) {
  const id = useId();
  const valid = typeof value === "number" && value >= 1 && value <= max;
  const error = valid ? undefined : t("countRange", { max });
  const down = valid && !disabled && value > 1 ? () => change(value - 1) : undefined;
  const up = valid && !disabled && value < max ? () => change(value + 1) : undefined;
  const editor = <div className={styles.param} data-invalid={!valid || undefined}>
    <Step number name={name} label={t("less") + " · " + label} act={down} />
    {inline && <label htmlFor={id}>{valid ? label : "1–" + max}</label>}
    <Input name={name} id={id} inputMode="numeric" autoComplete="off" role="spinbutton" required={!inline} aria-label={label}
      aria-valuemin={1} aria-valuemax={max} aria-valuenow={valid ? value : undefined}
      aria-describedby={error && !inline ? id + "-error" : undefined} title={error ?? label}
      invalid={!valid} value={value} disabled={disabled}
      onKeyDown={e => {
        if (e.nativeEvent.isComposing || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
        e.preventDefault();
        (e.key === "ArrowUp" ? up : down)?.();
      }}
      onChange={e => {
        const raw = e.currentTarget.value;
        change(/^[1-9][0-9]{0,2}$/.test(raw) && Number(raw) <= max ? Number(raw) : raw);
      }} />
    <Step number name={name} next label={t("more") + " · " + label} act={up} />
  </div>;
  return inline ? editor : <FormField label={label} id={id} error={error}>{editor}</FormField>;
}

// Compute disambiguators before filtering so a search never renumbers a choice.
export function pipelineChoices(pipelines: ResourceChoice[]) {
  const names = new Map<string, string[]>();
  const markers = new Map<string, string>();
  for (const p of pipelines) {
    if (!names.has(p.name)) names.set(p.name, []);
    names.get(p.name)!.push(p.id);
  }
  for (const ids of names.values()) {
    if (ids.length < 2) continue;
    const tails = ids.sort().map(id => id.length > 7 ? "…" + id.slice(-6) : id);
    const collision = new Set(tails).size !== ids.length;
    ids.forEach((id, i) => markers.set(id, collision ? "#" + (i + 1) + " · " + tails[i] : tails[i]!));
  }
  return pipelines.map(p => ({ ...p, marker: markers.get(p.id) }));
}

export function ParametersForm({ node, pipelines, disabled, change, t, inline }: {
  node: WorkflowNode; pipelines: ReturnType<typeof pipelineChoices>; disabled: boolean; change(value: WorkflowNode): void;
  t: Translate; inline?: boolean;
}) {
  const field = (name: string) => inline ? node.id + "-" + name : name;
  const pipeline = node.kind === "PIPELINE" ? node.pipelineId : undefined;
  const options = useMemo(() => {
    if (node.kind !== "PIPELINE") return [];
    const entries: SelectOption[] = [{ value: "", label: t("related"), shortLabel: inline ? t("auto") : undefined }];
    if (pipeline && !pipelines.some(p => p.id === pipeline)) entries.push({ value: pipeline, label: pipeline, disabled: true });
    for (const { id, name, marker } of pipelines) {
      entries.push({ value: id, label: name, description: id, shortLabel: marker && !inline ? marker + " · " + name : marker });
    }
    return entries;
  }, [node.kind, pipeline, pipelines, t, inline]);
  const optionLabel = (item: Option) => t(`option.${item}`);
  function choice<T extends Option>(name: string, label: string, value: T, values: readonly T[], set: (value: T) => void) {
    return <ModelChoice t={t} label={label} name={field(name)} value={value} inline={inline} disabled={disabled}
      options={values.map(item => ({ value: item, label: optionLabel(item),
        shortLabel: inline && (item === "OBSERVE" || item === "INVOKE") ? t(item === "OBSERVE" ? "observe" : "invoke") : undefined }))}
      change={item => set(item as T)} />;
  }
  switch (node.kind) {
    case "PIPELINE": if (node.pipelineRevision) {
      const pin = node.pipelineRevision;
      return inline ? <span className={styles.usage} title={pin.contentDigest} data-pinned={node.pipelineId}>
        {t("fixedVersion", { version: pin.revision })} · {pin.contentDigest.slice(7, 19)}
      </span> : <>
        <strong>{t("fixedVersion", { version: pin.revision })}</strong>
        <div className={styles.pipelineDetail}>{t("pipeline")}<Table.Identifier value={node.pipelineId!} /></div>
        <div className={styles.pipelineDetail}>{t("revisionId")}<Table.Identifier value={pin.id} /></div>
        <div className={styles.pipelineDetail}>{t("contentHash")}<Table.Identifier value={pin.contentDigest} /></div>
        <small>{t("sharedExplanation")}</small>
        <Button variant="secondary" disabled={disabled} data-action="unpin-pipeline" onClick={() => {
          const copy = { ...node };
          delete copy.pipelineRevision;
          change(copy);
        }}>{t("followActive")}</Button>
      </>;
    }
    return <>
      {choice("node-mode", t(inline ? "shortMode" : "mode"), node.mode, ["OBSERVE", "INVOKE"], mode => change({ ...node, mode }))}
      <ModelChoice pipeline t={t} name={field("node-pipeline")} label={t(inline ? "pipelineLabel" : "pipeline")} inline={inline}
        options={options} value={node.pipelineId ?? ""} disabled={disabled} change={value => {
          const copy = { ...node };
          if (value) copy.pipelineId = value;
          else delete copy.pipelineId;
          change(copy);
        }} />
      {!inline && node.pipelineId && <div className={styles.pipelineDetail}>
        <span>{pipelines.find(p => p.id === node.pipelineId)?.name}</span><Table.Identifier value={node.pipelineId} />
      </div>}
    </>;
    case "APPROVAL": return <CountField t={t} name={field("timeout-hours")} label={t(inline ? "hours" : "timeout")} inline={inline}
      value={node.timeoutHours} max={168} disabled={disabled} change={timeoutHours => change({ ...node, timeoutHours })} />;
    case "CODE_REVIEW": return <CountField t={t} name={field("minimum-reviews")} label={t(inline ? "people" : "reviews")} inline={inline}
      value={node.minimumReviews} max={8} disabled={disabled} change={minimumReviews => change({ ...node, minimumReviews })} />;
    case "SECURITY_CHECK": return choice("report-type", t("report"), node.reportType,
      ["STATIC_ANALYSIS", "DEPENDENCY_RISK"], reportType => change({ ...node, reportType }));
    case "SHADOW_BRANCH": return choice("branch-base", t(inline ? "shortBase" : "base"), node.base,
      ["TARGET", "SOURCE"], base => change({ ...node, base }));
    case "JIRA_SYNC": return choice("jira-direction", t(inline ? "shortSync" : "direction"), node.direction,
      ["PULL", "PUSH"], direction => change({ ...node, direction }));
    case "JIRA_TRANSITION": return <FormField label={t("targetStatus")} error={!inline && !validName(node.targetStatus) ? t("names") : undefined}>
      <Input required name={field("target-status")} title={node.targetStatus || t("unconfigured")} invalid={!validName(node.targetStatus)}
        autoComplete="off" value={node.targetStatus} disabled={disabled} placeholder={t("acceptance")}
        onChange={e => change({ ...node, targetStatus: e.currentTarget.value })} />
      {!inline && node.targetStatus.length > 14 && <small className={styles.longValue}>{node.targetStatus}</small>}
    </FormField>;
    default: return null;
  }
}
