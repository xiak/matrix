"use client";

import { forwardRef, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ButtonHTMLAttributes, type SelectHTMLAttributes } from "react";
import { createPortal } from "react-dom";
import * as Popper from "@radix-ui/react-popper";
import { Check, ChevronDown } from "lucide-react";
import { classNames } from "../utils";
import controls from "../form/Control.module.css";
import menu from "../selection-menu/SelectionMenu.module.css";
import styles from "./Select.module.css";

/** Keep platform pickers and native form events for directory-backed options. */
export const NativeSelect = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  function NativeSelect({ className, ...props }, ref) {
    return <select {...props} ref={ref} className={classNames(controls.control, className)} />;
  }
);

export type SelectOption = { value: string; label: string; disabled?: boolean; indented?: boolean };
export type SelectProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children" | "defaultValue" | "onChange" | "value" | "type"> & {
  options: readonly SelectOption[];
  value?: string;
  defaultValue?: string;
  onValueChange?(value: string): void;
  placeholder?: string;
  required?: boolean;
  invalid?: boolean;
  controlSize?: "small" | "default" | "large";
};

function fieldLabel(trigger: HTMLButtonElement | null) {
  if (!trigger || trigger.hasAttribute("aria-labelledby")) return;
  return trigger.getAttribute("aria-label") ?? (Array.from(trigger.labels ?? []).map((element) => {
    const copy = element.cloneNode(true) as HTMLElement;
    copy.querySelectorAll('button, input, select, textarea, [aria-hidden="true"]').forEach((control) => control.remove());
    return copy.textContent?.trim();
  }).filter(Boolean).join(" ") || undefined);
}

const enabledOption = '[role="option"]:not([aria-disabled="true"])';

function focusChoice(list: HTMLElement, option: HTMLElement | null) {
  (option ?? list).focus({ preventScroll: true });
  option?.scrollIntoView?.({ block: "nearest" });
}

export const Select = forwardRef<HTMLButtonElement, SelectProps>(function Select({
  options, value, defaultValue, onValueChange, placeholder = "", required, invalid,
  controlSize = "default", className, disabled, name, form, onKeyDown, onClick, ...props
}, forwardedRef) {
  const initialValue = useRef(defaultValue ?? value ?? (placeholder ? "" : options.find((option) => !option.disabled)?.value ?? ""));
  const listId = useId();
  const [localValue, setLocalValue] = useState(initialValue.current);
  const selectedValue = value ?? localValue;
  const selected = options.find((option) => option.value === selectedValue);
  const [popup, setPopup] = useState<{ container: HTMLElement; label?: string; shell: boolean } | null>(null);
  const [validationFailed, setValidationFailed] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const native = useRef<HTMLSelectElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const search = useRef({ text: "", at: 0 });
  const onValueChangeRef = useRef(onValueChange);
  useEffect(() => { onValueChangeRef.current = onValueChange; }, [onValueChange]);

  function choose(next: string) {
    setLocalValue(next);
    setValidationFailed(false);
    if (next !== selectedValue) onValueChange?.(next);
  }

  useEffect(() => {
    const owner = native.current?.form;
    if (!owner) return;
    const reset = () => {
      setLocalValue(initialValue.current);
      setValidationFailed(false);
      onValueChangeRef.current?.(initialValue.current);
    };
    owner.addEventListener("reset", reset);
    return () => owner.removeEventListener("reset", reset);
  }, []);

  const nativeOptions = useMemo(() => options.map((option) =>
    <option disabled={option.disabled} key={option.value} value={option.value}>{option.label}</option>
  ), [options]);

  const expanded = Boolean(popup) && !disabled;
  function open(button: HTMLButtonElement) {
    if (button.matches(":disabled")) return;
    setPopup({
      // A body portal is inert behind a native dialog.
      container: button.closest("dialog") ?? button.ownerDocument.body,
      label: fieldLabel(button),
      shell: Boolean(button.closest('[data-surface="shell"]'))
    });
  }
  if (disabled && popup) setPopup(null);
  useLayoutEffect(() => {
    if (!expanded || !list.current) return;
    const popup = list.current;
    const owner = popup.ownerDocument;
    const outside = (event: Event) => {
      if (event.target instanceof Node && !popup.contains(event.target) && !trigger.current?.contains(event.target)) setPopup(null);
    };
    owner.addEventListener("pointerdown", outside, true);
    owner.addEventListener("focusin", outside, true);
    search.current = { text: "", at: 0 };
    focusChoice(popup, popup.querySelector<HTMLElement>(enabledOption + '[aria-selected="true"]')
      ?? popup.querySelector<HTMLElement>(enabledOption));
    return () => {
      owner.removeEventListener("pointerdown", outside, true);
      owner.removeEventListener("focusin", outside, true);
    };
  }, [expanded]);

  function close(option?: HTMLElement) {
    setPopup(null);
    trigger.current?.focus({ preventScroll: true });
    if (option?.dataset.value !== undefined) choose(option.dataset.value);
  }

  function navigate(event: React.KeyboardEvent<HTMLDivElement>) {
    event.stopPropagation();
    if (event.nativeEvent.isComposing || event.altKey || event.metaKey || event.ctrlKey) return;
    const popup = event.currentTarget;
    const current = popup.ownerDocument.activeElement;
    const key = event.key;
    if (key === "Escape" || key === "Tab" || key === "Enter" || key === " ") {
      event.preventDefault();
      close(key !== "Escape" && current instanceof HTMLElement && current.matches(enabledOption) ? current : undefined);
      return;
    }
    const items = Array.from(popup.querySelectorAll<HTMLElement>(enabledOption));
    if (!items.length) return;
    const index = items.findIndex((item) => item === current);
    const next = (index + 1) % items.length;
    let target: HTMLElement | undefined;
    if (key === "ArrowDown") target = items[next];
    else if (key === "ArrowUp") target = items[index <= 0 ? items.length - 1 : index - 1];
    else if (key === "Home") target = items[0];
    else if (key === "End") target = items.at(-1);
    else if (key.length === 1) {
      const previous = event.timeStamp - search.current.at < 700 ? search.current.text : "";
      const letter = key.toLowerCase();
      const text = previous === letter ? letter : previous + letter;
      search.current = { text, at: event.timeStamp };
      const start = text.length > 1 ? Math.max(index, 0) : next;
      target = [...items.slice(start), ...items.slice(0, start)].find((item) => item.textContent?.toLowerCase().startsWith(text));
    } else return;
    event.preventDefault();
    if (target) focusChoice(popup, target);
  }

  return <span className={styles.root}>
    <button {...props} aria-haspopup="listbox" aria-controls={expanded ? listId : undefined} aria-expanded={expanded} aria-required={required || props["aria-required"] || undefined}
      aria-invalid={invalid || validationFailed || props["aria-invalid"] || undefined}
      className={classNames(controls.control, styles.trigger, className)} data-size={controlSize} data-state={expanded ? "open" : "closed"}
      data-placeholder={!selected || undefined} disabled={disabled} form={form}
      onClick={(event) => {
        onClick?.(event);
        if (event.defaultPrevented) return;
        if (expanded) close();
        else open(event.currentTarget);
      }}
      onKeyDown={(event) => {
        onKeyDown?.(event);
        if (event.defaultPrevented || disabled) return;
        if (event.key === "ArrowUp" || event.key === "ArrowDown") { event.preventDefault(); open(event.currentTarget); }
      }}
      ref={(element) => {
        trigger.current = element;
        if (typeof forwardedRef === "function") forwardedRef(element);
        else if (forwardedRef) forwardedRef.current = element;
      }} role="combobox" type="button">
      <span className={styles.value}>{selected?.label ?? placeholder}</span><ChevronDown aria-hidden="true" className={styles.icon} />
    </button>
    {popup && createPortal(
      <Popper.Root>
        <Popper.Anchor virtualRef={trigger} />
        <Popper.Content align="start" aria-label={popup.label} aria-labelledby={props["aria-labelledby"]} id={listId}
          className={classNames(menu.popup, styles.popup, options.length >= 64 && styles.large)} collisionPadding={10}
          data-surface={popup.shell ? "shell" : undefined} data-state="open"
          onKeyDown={navigate} ref={list} role="listbox" sideOffset={7.5} tabIndex={-1}>
          {options.map((option) => <div aria-selected={option.value === selectedValue} aria-disabled={option.disabled}
            className={menu.item} data-disabled={option.disabled || undefined} data-indented={option.indented || undefined} data-value={option.value} key={option.value}
            onPointerDown={(event) => { if (option.disabled) event.preventDefault(); }}
            onPointerMove={(event) => {
              if (!option.disabled && event.pointerType === "mouse") event.currentTarget.focus({ preventScroll: true });
            }}
            onClick={(event) => { if (!option.disabled) close(event.currentTarget); }}
            role="option" tabIndex={-1}>
            <span>{option.label}</span>{option.value === selectedValue ? <span className={menu.check}><Check aria-hidden="true" /></span> : null}
          </div>)}
        </Popper.Content>
      </Popper.Root>,
      popup.container
    )}
    {/* Native submission, validation and autofill stay behind the themed control. */}
    <select aria-hidden="true" className={styles.native} disabled={disabled} form={form} name={name}
      onChange={(event) => choose(event.target.value)} onInvalid={(event) => { event.preventDefault(); setValidationFailed(true); trigger.current?.focus(); }}
      ref={native} required={required} tabIndex={-1} value={selectedValue}>
      {!options.some((option) => option.value === "") ? <option value="">{placeholder}</option> : null}
      {nativeOptions}
    </select>
  </span>;
});
