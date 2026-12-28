"use client";

import { useId, useRef, useState, type ReactNode, type Ref } from "react";
import { Filter, Info, X } from "lucide-react";
import { Button } from "../button/Button";
import { SearchInput } from "../input/SearchInput";
import { Select, type SelectOption } from "../select/Select";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./TableToolbar.module.css";

export type TableFilter = {
  id: string; label: string; value: string; options: SelectOption[];
  defaultValue?: string; onChange(value: string): void;
};
export type TableToolbarLabels = {
  filters: string; clearSearch: string; clearFilters: string;
  removeFilter(label: string): string;
};

/** One query and disclosed structured conditions for one collection. */
export function TableToolbar({ search, searchRef, filters = [], labels, actions, status, tools, help, loading, pageActions }: {
  searchRef?: Ref<HTMLInputElement>;
  search: { label: string; placeholder?: string; description?: string; value: string; onChange(value: string): void };
  filters?: TableFilter[]; labels: TableToolbarLabels;
  actions?: ReactNode; loading?: boolean; status?: ReactNode; tools?: ReactNode; pageActions?: ReactNode;
  help?: { label: string; description: string };
}) {
  const [expanded, setExpanded] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const panelId = useId();
  const helpId = panelId + "-help";
  const toggle = useRef<HTMLButtonElement>(null);
  const active = filters.filter((filter) => filter.value !== (filter.defaultValue ?? "all"));
  const open = expanded && filters.length > 0;
  const reset = () => {
    active.forEach((filter) => filter.onChange(filter.defaultValue ?? "all"));
    // Clearing removes the reset control; keep focus on a stable collection tool.
    toggle.current?.focus();
  };
  return <div className={styles.root} onKeyDown={(event) => {
    if (!open || event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing) return;
    event.stopPropagation();
    setExpanded(false);
    toggle.current?.focus();
  }}>
    <div className={styles.bar}>
      {actions ? <div className={styles.actions}>{actions}</div> : null}
      <SearchInput ref={searchRef} className={styles.search} aria-label={search.label} aria-description={search.description} title={search.description ?? (search.placeholder ? search.label : undefined)} placeholder={search.placeholder ?? search.label}
        value={search.value} onChange={(event) => search.onChange(event.target.value)}
        clearAction={search.value ? { label: labels.clearSearch, onClear: () => search.onChange("") } : undefined} />
      {filters.length ? <Button ref={toggle} variant="ghost" className={styles.filterTrigger} aria-controls={open ? panelId : undefined} aria-expanded={open}
        onClick={() => setExpanded((current) => !current)}><Filter aria-hidden="true" /><span>{labels.filters}</span>{active.length ? <> <span className={styles.count}>{active.length}</span></> : null}</Button> : null}
      {loading || status || tools ? <div className={styles.outcome}>
        {loading || status ? <span className={styles.status} role="status" aria-busy={loading || undefined}>{loading ? <Skeleton /> : status}</span> : null}
        {tools ? <div className={styles.tools}>{tools}</div> : null}
      </div> : null}
      {help ? <Button variant="ghost" size="small" className={styles.helpTrigger} aria-label={help.label} title={help.label}
        aria-expanded={helpOpen} aria-controls={helpId} onClick={() => setHelpOpen((open) => !open)}>
        <Info aria-hidden="true" /><span>{help.label}</span>
      </Button> : null}
      {pageActions}
    </div>
    {open ? <div id={panelId} role="group" aria-label={labels.filters} className={styles.filters}>
      {filters.map((filter) => <div className={styles.field} key={filter.id}><span>{filter.label}</span>
        <Select aria-label={filter.label} options={filter.options} value={filter.value} onValueChange={filter.onChange} />
      </div>)}
    </div> : null}
    {active.length ? <div className={styles.conditions}>
      {active.map((filter) => { const label = `${filter.label}: ${filter.options.find((option) => option.value === filter.value)?.label ?? filter.value}`;
        return <Button className={styles.chip} key={filter.id} variant="secondary" size="small" aria-label={labels.removeFilter(label)}
          onClick={() => { filter.onChange(filter.defaultValue ?? "all"); toggle.current?.focus(); }}><span>{label}</span><X aria-hidden="true" /></Button>;
      })}
      <Button variant="ghost" size="small" onClick={reset}>{labels.clearFilters}</Button>
    </div> : null}
    {help ? <p className={styles.helpText} id={helpId} hidden={!helpOpen}>{help.description}</p> : null}
  </div>;
}
