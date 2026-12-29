"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import {
  Building2, ChevronDown, ChevronRight, Boxes, Folder, FolderTree, ListTree, Maximize2, Minimize2, Minus, Network, Plus,
  Scan, Search, Table2, UnfoldVertical, UserRoundMinus, UsersRound, Workflow
} from "lucide-react";
import { Button, SearchInput, TreeSkeleton, ChartSkeleton } from "@ui/xiak";
import { matchingDepartments, type departmentTree, type Member } from "../domain/enterprise";
import styles from "./Organization.module.css";

type Tree = ReturnType<typeof departmentTree>;
type Props = {
  loading?: boolean;
  company: string;
  tree: Tree;
  members: Member[];
  selected?: string | null;
  onSelect(id?: string | null): void;
  counts: boolean;
  children: ReactNode;
  expanded: boolean;
  toggleTable(): void;
  outline: boolean;
  setOutline(value: boolean): void;
  tableOnly: boolean;
  onTableOnly(next: boolean): void;
};

const topIcons = [Network, Boxes, FolderTree, UsersRound];
type Node = {
  id: string;
  name: string;
  parent: string;
  depth: number;
  count: number;
  branch: boolean;
  index: number;
  x: number;
};

// Empty string is reserved for the enterprise root. IAM department IDs are non-empty.
// Work in sibling slots. Each level stays ordered, even when a deep subtree
// would otherwise intersect its neighbour. No recursion on imported hierarchies.
function layout(company: string, tree: Tree, members: Member[], query: string, folded: Set<string>) {
  const matches = matchingDepartments(tree, query);
  const totals = new Map<string | null, number>();
  for (const { departmentId } of members) totals.set(departmentId, (totals.get(departmentId) ?? 0) + 1);
  for (let i = tree.length - 1; i >= 0; i--) {
    const { id, parentId } = tree[i]!.department;
    if (parentId) totals.set(parentId, (totals.get(parentId) ?? 0) + (totals.get(id) ?? 0));
  }
  const root: Node = { id: "", name: company, parent: "", depth: 0, count: members.length, branch: false, x: 0, index: 0 };
  const nodes = new Map([["", root]]);
  const families = new Map<string, Node[]>();
  const levels: Node[][] = [[root]];
  for (const { department: { id, displayName, parentId }, depth } of tree) {
    if (matches && !matches.has(id)) continue;
    const parent = nodes.get(parentId ?? "");
    if (!parent) continue;
    parent.branch = true;
    if (folded.has(parent.id)) continue;
    const siblings = families.get(parent.id) ?? [];
    const node = { id, name: displayName, parent: parent.id, depth: depth + 1, count: totals.get(id) ?? 0,
      branch: false, index: siblings.length, x: 0 };
    nodes.set(id, node);
    siblings.push(node);
    families.set(parent.id, siblings);
    (levels[node.depth] ??= []).push(node);
  }
  // Put wider top-level branches near the centre, independently of which
  // branches are expanded. Keep directory order stable in the list view.
  const roots = levels[1];
  if (roots && roots.length > 2) {
    const degrees = new Map<string, number>();
    for (const { department } of tree) {
      if (department.parentId) degrees.set(department.parentId, 1 + (degrees.get(department.parentId) ?? 0));
    }
    const branches = roots.filter(n => degrees.has(n.id)).sort((a, b) => degrees.get(b.id)! - degrees.get(a.id)!);
    const leaves = roots.filter(n => !degrees.has(n.id));
    const slots = Array.from(roots.keys()).sort((a, b) => Math.abs(2*a+1-roots.length) - Math.abs(2*b+1-roots.length));
    branches.forEach((node, index) => { node.index = slots[index]!; });
    slots.slice(branches.length).sort((a,b) => a-b).forEach((slot,index) => { leaves[index]!.index = slot; });
    roots.sort((a,b) => a.index-b.index);
  }
  let min = 0, max = 0;
  for (const row of levels.slice(1)) {
    if (row[0]!.depth > 1) row.sort((a, b) => nodes.get(a.parent)!.x - nodes.get(b.parent)!.x);
    let last = -Infinity;
    for (const node of row) {
      const target = nodes.get(node.parent)!.x + node.index - (families.get(node.parent)!.length - 1) / 2;
      node.x = Math.max(last + 1, target);
      last = node.x;
    }
    const first = row[0]!, end = row[row.length - 1]!;
    const shift = (nodes.get(first.parent)!.x + nodes.get(end.parent)!.x - first.x - end.x) / 2;
    for (const node of row) {
      node.x += shift;
      min = Math.min(min, node.x);
      max = Math.max(max, node.x);
    }
  }
  return { nodes, min, max, depth: levels.length - 1, noMatch: matches?.size === 0, unassigned: totals.get(null) ?? 0 };
}

type Plan = ReturnType<typeof layout>;
const initialView = { zoom: 1, x: 0, y: 0 };

function Chart({ plan, selected, counts, folded, select, toggle, expanded, toggleTable }: Pick<Props, "counts" | "selected" | "expanded" | "toggleTable"> & {
  plan: Plan; folded: Set<string>; select(id: string): void; toggle(id: string): void;
}) {
  const t = useTranslations("Enterprise");
  const board = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 900, height: 445 });
  const [view, setView] = useState(initialView);
  const drag = useRef<{ x: number; y: number; pointer: number } | null>(null);
  useLayoutEffect(() => {
    const element = board.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry?.contentRect.width && entry.contentRect.height) setSize({ width: entry.contentRect.width, height: entry.contentRect.height });
    });
    observer.observe(element);
    const wheel = (event: WheelEvent) => {
      if (event.ctrlKey || event.metaKey || !event.deltaY) return;
      event.preventDefault();
      zoom(event.deltaY > 0 ? -1 : 1);
    };
    element.addEventListener("wheel", wheel, { passive: false });
    return () => { observer.disconnect(); element.removeEventListener("wheel", wheel); };
  }, []);
  function zoom(step: number) {
    setView(current => ({ ...current, zoom: Math.max(.5, Math.min(2.5, Math.round(current.zoom * 10 + step) / 10)) }));
  }
  const { width, height } = size;
  const dense = height < 390;
  const mobile = width < 620;
  const dx = dense ? 180 : 194;
  const dy = dense ? Math.min(110, Math.max(72, Math.round((height - 132) / 2))) : 118;
  const half = (depth: number) => depth > 1 ? dense ? 20 : 24 : dense ? 23 : 30;
  const chartWidth = (plan.max - plan.min) * dx + 180;
  const chartHeight = half(0) + plan.depth * dy + half(plan.depth);
  const scale = Math.max(mobile ? .75 : .8, Math.min(Math.min(1.16, Math.max(1, width / 1320)), (width - (dense ? 42 : 64)) / chartWidth,
    (height - (dense ? 68 : 108)) / chartHeight)) * view.zoom;
  const anchor = plan.nodes.get(selected ?? "") ?? plan.nodes.get("")!;
  const centerX = (plan.max + plan.min) * dx / 2;
  const centerY = chartHeight / 2;
  const tx = width / 2 - (chartWidth * scale > width ? anchor.x * dx : centerX) * scale + view.x;
  const ty = height / 2 - (chartHeight * scale > height - 40 ? half(0) + anchor.depth * dy : centerY) * scale + view.y;
  const y = (node: Node) => half(0) + node.depth * dy;
  const nodes = Array.from(plan.nodes.values());
  function edge(node: Node) {
    const parent = plan.nodes.get(node.parent)!;
    const start = y(parent) + half(parent.depth);
    const end = y(node) - half(node.depth);
    const mid = (start + end) / 2;
    const from = parent.x * dx, to = node.x * dx;
    const r = Math.min(9, Math.abs(to - from) / 2, (end - start) / 2);
    const turn = Math.sign(to - from) * r;
    return <path key={node.id} d={from === to ? `M${from} ${start}V${end}` :
      `M${from} ${start}V${mid-r}Q${from} ${mid} ${from+turn} ${mid}H${to-turn}Q${to} ${mid} ${to} ${mid+r}V${end}`} />;
  }
  const branches = nodes.slice(1);
  const active = (node: Node) => node.id === selected || node.parent === selected;
  return <>
    <div ref={board} className={styles.chart} data-dense={dense}
      onPointerDown={event => {
        if (event.button !== 0 || (event.target as Element).closest("button")) return;
        drag.current = { x: event.clientX - view.x, y: event.clientY - view.y, pointer: event.pointerId };
        event.currentTarget.setPointerCapture(event.pointerId);
      }}
      onPointerMove={event => {
        const pan = drag.current;
        if (pan?.pointer === event.pointerId) setView({ ...view, x: event.clientX - pan.x, y: event.clientY - pan.y });
      }}
      onLostPointerCapture={() => { drag.current = null; }}>
      <svg role="group" aria-label={t("chart")} width="100%" height="100%">
        <g transform={`translate(${Math.round(tx)} ${Math.round(ty)}) scale(${scale})`}>
          <g className={styles.lines}>{branches.filter(node => !active(node)).map(edge)}</g>
          <g className={styles.path}>{branches.filter(active).map(edge)}</g>
          {nodes.map(node => {
            const w = !node.depth ? 178 : node.depth === 1 ? 164 : 152;
            const h = half(node.depth);
            // Keep the branch control between rows, including in the dense layout.
            const branchGap = dy - h - half(node.depth + 1);
            const Icon = !node.depth ? Building2 : node.depth > 1 ? Folder : topIcons[node.index % topIcons.length]!;
            const expanded = !folded.has(node.id);
            const caption = t(expanded ? "collapse" : "expand", { name: node.name });
            return <g key={node.id} transform={`translate(${node.x * dx} ${y(node)})`}>
              <foreignObject x={-w/2} y={-h} width={w} height={h*2}>
                <button type="button" className={styles.node} data-department={node.id} data-kind={node.depth === 0 ? "root" : node.depth === 1 ? node.index % 4 : "leaf"}
                  aria-pressed={node.id === (selected === undefined ? "" : selected)} title={node.name + (node.id ? " · " + node.id : "")}
                  onClick={() => select(node.id)}>
                  <i><Icon aria-hidden="true" /></i><span>{node.name}</span>{counts && <small>{node.count}</small>}
                </button>
              </foreignObject>
              {node.branch && <foreignObject x={-branchGap / 2} y={h} width={branchGap} height={branchGap}>
                <button type="button" className={styles.fold} aria-label={caption} aria-expanded={expanded} title={caption}
                  onClick={() => toggle(node.id)}>{expanded ? <Minus /> : <Plus />}</button>
              </foreignObject>}
            </g>;
          })}
        </g>
      </svg>
    </div>
    <div className={styles.fit}>
      <Button iconOnly size="small" variant="ghost" aria-label={t("fit")} title={t("fit")} onClick={() => setView(initialView)}><Scan /></Button>
      <Button iconOnly size="small" variant="ghost" aria-label={t(expanded ? "restore" : "maximize")} title={t(expanded ? "restore" : "maximize")}
        onClick={toggleTable}>{expanded ? <Minimize2 /> : <Maximize2 />}</Button>
    </div>
    <div className={styles.zoom}>
      <Button iconOnly size="small" variant="ghost" aria-label={t("zoomOut")} disabled={view.zoom <= .5} onClick={() => zoom(-1)}><Minus /></Button>
      <Button variant="ghost" size="small" title={t("zoomReset")} onClick={() => setView(initialView)}>{Math.round(view.zoom * 100)}%</Button>
      <Button iconOnly size="small" variant="ghost" aria-label={t("zoomIn")} disabled={view.zoom >= 2.5} onClick={() => zoom(1)}><Plus /></Button>
    </div>
  </>;
}
export function OrganizationChart({ loading = false, company, tree, members, counts, selected, onSelect, children, expanded, toggleTable, tableOnly, onTableOnly, outline, setOutline }: Props) {
  const t = useTranslations("Enterprise");
  const [filter, setFilter] = useState("");
  const [folds, setFolds] = useState(new Set<string>());
  const [searchFolds, setSearchFolds] = useState(new Set<string>());
  const search = useRef<HTMLInputElement>(null);
  const split = useRef<HTMLDivElement>(null);
  const [percent, setPercent] = useState(36);
  const collapsed = filter.trim() ? searchFolds : folds;
  const updateFolds = filter.trim() ? setSearchFolds : setFolds;
  const plan = useMemo(() => layout(company, tree, members, filter, collapsed), [company, tree, members, filter, collapsed]);
  function changeFilter(value: string) { setFilter(value); setSearchFolds(new Set()); }
  function select(id: string) { onSelect(id || undefined); }
  function toggle(id: string) {
    const next = new Set(collapsed);
    if (next.has(id)) next.delete(id);
    else {
      next.add(id);
      let cursor = selected ? plan.nodes.get(selected) : undefined;
      while (cursor?.id) {
        if (cursor.parent === id) { select(id); break; }
        cursor = plan.nodes.get(cursor.parent);
      }
    }
    updateFolds(next);
  }
  function show(view: "chart" | "outline" | "sheet") {
    if (view !== "sheet") setOutline(view === "outline");
    onTableOnly(view === "sheet");
    if (expanded) toggleTable();
  }
  function focusSearch() {
    onTableOnly(false);
    if (search.current?.closest("[hidden]")) requestAnimationFrame(() => search.current?.focus());
    else search.current?.focus();
  }
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || event.defaultPrevented ||
          (event.target as Element)?.closest?.("input,textarea,select,[contenteditable]") || document.querySelector('[role="dialog"],dialog[open]')) return;
      event.preventDefault();
      onTableOnly(false);
      if (search.current?.closest("[hidden]")) requestAnimationFrame(() => search.current?.focus());
      else search.current?.focus();
    }
    document.addEventListener("keydown", shortcut);
    return () => document.removeEventListener("keydown", shortcut);
  }, [onTableOnly]);
  function resize(value: number) {
    const next = Math.max(18, Math.min(73, Math.round(value)));
    if (expanded) toggleTable();
    setPercent(next);
    split.current?.style.setProperty("--members", next + "%");
  }
  const current = tableOnly ? "sheet" : outline ? "outline" : "chart";
  const allLabel = t(collapsed.size ? "expandAll" : "collapseAll");
  return <>
    <nav className={styles.tools} aria-label={t("orgTitle")}>
      {([["chart", Workflow], ["outline", ListTree], ["sheet", Table2]] as const).map(([key, Icon]) =>
        <Button key={key} iconOnly variant="ghost" aria-label={t(key)} title={t(key)} aria-pressed={current === key}
          onClick={() => show(key)}><Icon /></Button>)}
      <hr />
      <Button iconOnly variant="ghost" aria-label={t("findDept")} title={t("findDept")} onClick={focusSearch}><Search /></Button>
      <Button iconOnly variant="ghost" aria-label={allLabel} title={allLabel} disabled={loading} onClick={() => {
        onTableOnly(false);
        if (collapsed.size) updateFolds(new Set());
        else {
          const parents = new Set(tree.flatMap(({ department }) => department.parentId ? [department.parentId] : []));
          updateFolds(parents);
          if (selected && plan.nodes.get(selected)?.parent) onSelect();
        }
      }}><UnfoldVertical /></Button>
    </nav>
    <div className={styles.split} ref={split} data-expanded={expanded} data-table={tableOnly}>
      <nav className={styles.board} id="console-product-navigation" aria-label={t("departments")} data-outline={outline} hidden={tableOnly}>
        <div className={styles.search}>
          <SearchInput aria-label={t("findDept")} placeholder={t("searchDept")} value={filter} ref={search}
            onChange={event => changeFilter(event.target.value)}
            onKeyDown={event => {
              if (loading || event.key !== "Enter" || event.nativeEvent.isComposing || !filter.trim()) return;
              const term = filter.trim().toLowerCase();
              const match = Array.from(plan.nodes.values()).find(n => n.id && (n.id.toLowerCase().includes(term) || n.name.toLowerCase().includes(term)));
              if (match) {
                const next = new Set(folds);
                let path = match;
                while (path.id) { next.delete(path.parent); path = plan.nodes.get(path.parent)!; }
                setFolds(next);
                changeFilter("");
                select(match.id);
                search.current?.blur();
              }
            }}
            clearAction={filter ? { label: t("clearDept"), onClear: () => changeFilter("") } : undefined} />
          {!filter && <kbd>/</kbd>}
        </div>
        {loading ? <div className={styles.pendingView}>
          {outline ? <TreeSkeleton /> : <ChartSkeleton hierarchy />}
        </div> : plan.noMatch ? <p role="status" className={styles.blank}>{t("noDeptMatch")}</p> : outline ?
          <div className={styles.outline}>
            {Array.from(plan.nodes.values()).map(node => {
              const expanded = !collapsed.has(node.id);
              const label = t(expanded ? "collapse" : "expand", { name: node.name });
              return <div key={node.id} data-selected={node.id === (selected === undefined ? "" : selected)}>
                <svg width={Math.min(node.depth * 22, 130)} height="1" aria-hidden="true" />
                {node.branch ? <Button iconOnly variant="ghost" size="small" aria-label={label} title={label} aria-expanded={expanded}
                  onClick={() => toggle(node.id)}>{expanded ? <ChevronDown /> : <ChevronRight />}</Button> : <span />}
                <button type="button" data-department={node.id} title={node.name + " · " + (node.id || company)} onClick={() => select(node.id)}>
                  {node.id ? <Folder /> : <Building2 />}<span>{node.name}</span>{counts && <small>{node.count}</small>}
                </button>
              </div>;
            })}
            {!filter && <div data-selected={selected === null}>
              <span /><button type="button" onClick={() => onSelect(null)}><UserRoundMinus /><span>{t("unassigned")}</span>
                {counts && <small>{plan.unassigned}</small>}</button>
            </div>}
          </div> :
          <Chart key={filter} plan={plan} selected={selected} folded={collapsed} select={select} toggle={toggle}
            counts={counts} expanded={expanded} toggleTable={toggleTable} />}
      </nav>
      <div className={styles.members}>
        {!tableOnly && <div role="separator" aria-label={t("resize")} aria-orientation="horizontal" className={styles.grab} tabIndex={0}
          aria-valuemin={18} aria-valuemax={73} aria-valuenow={percent}
          onKeyDown={event => {
            if (event.key === "ArrowUp" || event.key === "ArrowDown") {
              event.preventDefault();
              resize(percent + (event.key === "ArrowUp" ? 4 : -4));
            }
          }}
          onPointerDown={event => { event.preventDefault(); event.currentTarget.setPointerCapture(event.pointerId); }}
          onPointerMove={event => {
            if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
            const bounds = split.current!.getBoundingClientRect();
            resize((bounds.bottom - event.clientY) * 100 / bounds.height);
          }} />}
        {children}
      </div>
    </div>
  </>;
}
