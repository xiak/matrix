"use client";

import { useId, useRef, useState, type ReactNode, type Ref } from "react";
import { Filter, Info, X } from "lucide-react";
import { Button } from "../button/Button";
import type { InputProps } from "../input/Input";
import { ExpandableSearch, SearchInput, type ExpandableSearchProps } from "../input/SearchInput";
import { Select, type SelectOption } from "../select/Select";
import { Skeleton } from "../skeleton/Skeleton";
import { classNames } from "../utils";
import styles from "./TableToolbar.module.css";

export type TableFilter = {
  id: string; label: string; value: string; options: SelectOption[];
  defaultValue?: string; disabled?: boolean; onChange(value: string): void;
};
export type TableToolbarLabels = {
  filters: string; clearSearch: string; clearFilters: string;
  removeFilter(label: string): string;
};

type ToolbarSearch = Pick<InputProps, "name" | "maxLength" | "invalid" | "aria-describedby" | "onKeyDown"> & {
  label: string; placeholder?: string; description?: string; value: string; onChange(value: string): void;
  submit?: { label: string; action?: string; clearAction?: string; applied?: string; onSubmit(value: string): void };
};

type ToolbarProps = {
  variant?: "inset" | "plain"; className?: string;
  controls?: ReactNode; actions?: ReactNode; loading?: boolean; status?: ReactNode; tools?: ReactNode; pageActions?: ReactNode;
  help?: { label: string; description: string };
  expandableSearch?: ExpandableSearchProps;
} & ({
  labels: TableToolbarLabels; search?: ToolbarSearch; searchRef?: Ref<HTMLInputElement>;
  filters?: TableFilter[]; onClearFilters?(): void;
} | { labels?: never; search?: never; searchRef?: never; filters?: never; onClearFilters?: never });

/** Persistent scope controls stay visible. Optional filters can collapse independently of the keyword. */
export function TableToolbar({ variant = "inset", className, controls, search, searchRef, expandableSearch, filters = [], onClearFilters,
  labels, actions, status, tools, help, loading, pageActions }: ToolbarProps) {
  const [expanded, setExpanded] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const panelId = useId();
  const helpId = panelId + "-help";
  const toggle = useRef<HTMLButtonElement>(null);
  const active = filters.filter((filter) => filter.value !== (filter.defaultValue ?? "all"));
  const open = expanded && filters.length > 0;
  const reset = () => {
    if (onClearFilters) onClearFilters();
    else active.forEach((filter) => filter.onChange(filter.defaultValue ?? "all"));
    // Clearing removes the reset control; keep focus on a stable collection tool.
    toggle.current?.focus();
  };
  const submit = search?.submit;
  const outcome = loading || status || tools ? <div className={styles.outcome}>
    {loading || status ? <span className={styles.status} role="status" aria-busy={loading || undefined}>{loading ? <Skeleton /> : status}</span> : null}
    {tools ? <div className={styles.tools}>{tools}</div> : null}
  </div> : null;
  return <div className={classNames(styles.root, className)} data-table-toolbar={variant} onKeyDown={(event) => {
    if (!open || event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing) return;
    event.stopPropagation();
    setExpanded(false);
    toggle.current?.focus();
  }}>
    <div className={styles.bar}>
      {actions ? <div className={styles.actions}>{actions}</div> : null}
      {search && <SearchInput ref={searchRef} className={styles.search} aria-label={search.label} aria-description={search.description}
        title={search.description ?? (search.placeholder ? search.label : undefined)} placeholder={search.placeholder ?? search.label}
        name={search.name} maxLength={search.maxLength} autoComplete="off" invalid={search.invalid}
        aria-describedby={search["aria-describedby"]} onKeyDown={search.onKeyDown}
        value={search.value} onChange={(event) => search.onChange(event.target.value)}
        submitAction={submit && { label: submit.label, action: submit.action, onSubmit: () => submit.onSubmit(search.value) }}
        clearAction={search.value || submit?.applied ? {
          label: labels.clearSearch, action: submit?.clearAction, applied: !!submit?.applied,
          onClear: () => { search.onChange(""); if (submit?.applied) submit.onSubmit(""); }
        } : undefined} />}
      {controls && <div className={styles.controls}>{controls}</div>}
      {labels && filters.length ? <Button ref={toggle} variant="ghost" className={styles.filterTrigger} aria-controls={open ? panelId : undefined} aria-expanded={open}
        onClick={() => setExpanded((current) => !current)}><Filter aria-hidden="true" /><span>{labels.filters}</span>{active.length ? <> <span className={styles.count}>{active.length}</span></> : null}</Button> : null}
      {expandableSearch ? <ExpandableSearch {...expandableSearch}>{outcome}</ExpandableSearch> : outcome}
      {help ? <Button variant="ghost" size="small" className={styles.helpTrigger} aria-label={help.label} title={help.label}
        aria-expanded={helpOpen} aria-controls={helpId} onClick={() => setHelpOpen((open) => !open)}>
        <Info aria-hidden="true" /><span>{help.label}</span>
      </Button> : null}
      {pageActions}
    </div>
    {labels && open ? <div id={panelId} role="group" aria-label={labels.filters} className={styles.filters}>
      {filters.map((filter) => <div className={styles.field} key={filter.id}><span>{filter.label}</span>
        <Select disabled={filter.disabled} aria-label={filter.label} options={filter.options} value={filter.value} onValueChange={filter.onChange} />
      </div>)}
    </div> : null}
    {labels && active.length ? <div className={styles.conditions}>
      {active.map((filter) => { const label = `${filter.label}: ${filter.options.find((option) => option.value === filter.value)?.label ?? filter.value}`;
        return <Button className={styles.chip} key={filter.id} variant="secondary" size="small" aria-label={labels.removeFilter(label)}
          onClick={() => { filter.onChange(filter.defaultValue ?? "all"); toggle.current?.focus(); }}><span>{label}</span><X aria-hidden="true" /></Button>;
      })}
      <Button variant="ghost" size="small" onClick={reset}>{labels.clearFilters}</Button>
    </div> : null}
    {help ? <p className={styles.helpText} id={helpId} hidden={!helpOpen}>{help.description}</p> : null}
  </div>;
}
