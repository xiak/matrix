"use client";

import { forwardRef, useImperativeHandle, useRef } from "react";
import { Search, X } from "lucide-react";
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
