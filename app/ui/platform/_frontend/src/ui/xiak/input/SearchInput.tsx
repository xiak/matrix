"use client";

import { forwardRef, useId, useImperativeHandle, useLayoutEffect, useRef, useState, type ReactNode, type Ref } from "react";
import { ChevronsRight, Search, X } from "lucide-react";
import { Input, type InputProps } from "./Input";
import { Button } from "../button/Button";
import { classNames } from "../utils";
import styles from "./SearchInput.module.css";

type SearchInputProps = InputProps & {
  "aria-label": string;
  clearAction?: { label: string; action?: string; applied?: boolean; onClear(): void };
  submitAction?: { label: string; action?: string; onSubmit(): void };
};

export const SearchInput = forwardRef<HTMLInputElement, SearchInputProps>(function SearchInput({
  className, clearAction, submitAction, onKeyDown, ...props
}, ref) {
  const input = useRef<HTMLInputElement>(null);
  useImperativeHandle(ref, () => input.current!);
  // A submitted query can still be active after the draft has been erased.
  const canClear = clearAction && !props.readOnly && (props.value !== "" || clearAction.applied);
  const field = <div className={classNames(styles.root, !submitAction && className)} data-clearable={clearAction ? "true" : undefined}>
    {!submitAction && <Search aria-hidden="true" />}
    <Input {...props} className={styles.input} ref={input} type="search" onKeyDown={(event) => {
      onKeyDown?.(event);
      if (event.defaultPrevented || event.nativeEvent.isComposing || event.key !== "Escape" ||
          props.readOnly || !clearAction || (!event.currentTarget.value && !clearAction.applied)) return;
      event.preventDefault();
      event.stopPropagation();
      clearAction.onClear();
      input.current?.focus();
    }} />
    {canClear && <Button aria-label={clearAction.label} data-action={clearAction.action} className={styles.clear}
      disabled={props.disabled} iconOnly onClick={() => { clearAction.onClear(); input.current?.focus(); }}
      size="small" variant="ghost"><X aria-hidden="true" /></Button>}
  </div>;
  if (!submitAction) return field;
  return <form className={classNames(styles.form, className)} role="search" aria-label={props["aria-label"]}
    onSubmit={event => {
      event.preventDefault();
      if (!props.invalid && !props.disabled) submitAction.onSubmit();
    }}>
    {field}
    <Button type="submit" variant="secondary" iconOnly data-action={submitAction.action} disabled={props.invalid || props.disabled}
      aria-label={submitAction.label} title={submitAction.label}><Search aria-hidden /></Button>
  </form>;
});

export type ExpandableSearchProps = {
  name: string; label: string; placeholder?: string; maxLength?: number; invalid?: boolean; disabled?: boolean;
  "aria-describedby"?: string;
  labels: { clearSearch: string; collapseSearch: string };
  value: string; onChange(value: string): void;
  focusRef?: Ref<HTMLInputElement | HTMLButtonElement>; toggleAction?: string;
} & ({ expanded: boolean; onExpandedChange(open: boolean): void } | { expanded?: never; onExpandedChange?: never });

/** The leading content and search share one row. Only an explicit open moves focus. */
export function ExpandableSearch({ children, available = true, disabled, name, label, labels, placeholder, maxLength, invalid, value, onChange,
  focusRef, toggleAction, expanded, onExpandedChange, "aria-describedby": description }: ExpandableSearchProps & { children?: ReactNode; available?: boolean }) {
  const [opened, setOpened] = useState(!!value);
  const open = available && (expanded ?? (opened || !!value));
  const panel = useId();
  const input = useRef<HTMLInputElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const focusOnOpen = useRef(false);
  useImperativeHandle(available ? focusRef : undefined, () => open ? input.current! : toggle.current!, [open]);
  useLayoutEffect(() => {
    if (open && focusOnOpen.current) input.current?.focus({ preventScroll: true });
    focusOnOpen.current = false;
  }, [open]);
  const close = () => {
    if (onExpandedChange) onExpandedChange(false);
    else {
      setOpened(false);
      if (value) onChange("");
    }
    toggle.current?.focus({ preventScroll: true });
  };
  const change = (text: string) => {
    if (expanded === undefined && !opened) setOpened(true);
    onChange(text);
  };
  const action = open ? labels.collapseSearch : label;
  return <div className={styles.expandable} data-expandable-search={name} data-open={open || undefined}>
    <div className={styles.leading}>{children}</div>
    {available && <div className={styles.controls} onKeyDown={event => {
      if (open && event.key === "Escape" && !event.nativeEvent.isComposing && !event.defaultPrevented) {
        event.preventDefault();
        event.stopPropagation();
        close();
      }
    }}>
      <div id={panel} className={styles.reveal} hidden={!open} inert={!open}>
        <SearchInput ref={input} className={styles.field} name={open ? name : undefined} autoComplete="off" disabled={disabled}
          aria-label={label} aria-describedby={description} placeholder={placeholder ?? label} maxLength={maxLength} invalid={invalid}
          value={value} onChange={event => change(event.currentTarget.value)}
          clearAction={value ? { label: labels.clearSearch, onClear: () => change("") } : undefined} />
      </div>
      <Button ref={toggle} variant="ghost" iconOnly size="small" disabled={disabled} aria-controls={panel} aria-expanded={open}
        aria-label={action} title={action} data-action={toggleAction} data-search-toggle={name}
        onClick={() => {
          if (open) return close();
          focusOnOpen.current = true;
          if (onExpandedChange) onExpandedChange(true);
          else setOpened(true);
        }}>
        {open ? <ChevronsRight aria-hidden /> : <Search aria-hidden />}
      </Button>
    </div>}
  </div>;
}
