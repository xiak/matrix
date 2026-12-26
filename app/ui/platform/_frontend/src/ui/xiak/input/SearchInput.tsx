"use client";

import { forwardRef, useImperativeHandle, useRef } from "react";
import { Search, X } from "lucide-react";
import { Input, type InputProps } from "./Input";
import { Button } from "../button/Button";
import { classNames } from "../utils";
import styles from "./SearchInput.module.css";

export const SearchInput = forwardRef<HTMLInputElement, InputProps & { "aria-label": string; clearAction?: { label: string; onClear(): void } }>(function SearchInput({ className, clearAction, onKeyDown, ...props }, ref) {
  // Reserve the same text area before and after a controlled clear.
  // An empty field must not expose an actionable or focusable clear control.
  const input = useRef<HTMLInputElement>(null);
  useImperativeHandle(ref, () => input.current!);
  return <div className={classNames(styles.root, className)} data-clearable={clearAction ? "true" : undefined}>
    <Search aria-hidden="true" />
    <Input {...props} className={styles.input} ref={input} type="search" onKeyDown={(event) => {
      onKeyDown?.(event);
      if (event.defaultPrevented || event.nativeEvent.isComposing || event.key !== "Escape" ||
          props.readOnly || !clearAction || !event.currentTarget.value) return;
      event.preventDefault();
      event.stopPropagation();
      clearAction.onClear();
    }} />
    {clearAction && !props.readOnly && props.value !== "" ? <Button aria-label={clearAction.label} className={styles.clear} disabled={props.disabled} iconOnly onClick={() => { clearAction.onClear(); input.current?.focus(); }} size="small" variant="ghost"><X aria-hidden="true" /></Button> : null}
  </div>;
});
