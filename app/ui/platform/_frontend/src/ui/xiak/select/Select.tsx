"use client";

import { forwardRef, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ButtonHTMLAttributes, type SelectHTMLAttributes } from "react";
import { createPortal } from "react-dom";
import * as Popper from "@radix-ui/react-popper";
import { Check, ChevronDown } from "lucide-react";
import { SearchInput } from "../input/SearchInput";
import { DelayedSpinner } from "../progress/Progress";
import { popoverSurface, usePopover, menuPlacement } from "../popover/Popover";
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

export type SelectOption = { value: string; label: string; description?: string; shortLabel?: string; disabled?: boolean; indented?: boolean };
export type SelectProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children" | "defaultValue" | "onChange" | "value" | "type"> & {
  options: readonly SelectOption[];
  value?: string;
  defaultValue?: string;
  onValueChange?(value: string): void;
  placeholder?: string;
  required?: boolean;
  invalid?: boolean;
  controlSize?: "small" | "default" | "large";
  popupClassName?: string;
  popupAnchor?: React.RefObject<HTMLElement | null>;
  sideOffset?: number;
  filter?: { label: string; clear: string; empty: string; name?: string };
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
  controlSize = "default", className, popupClassName, popupAnchor, sideOffset = 7.5, filter, disabled, name, form, onKeyDown, onClick, ...props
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
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState<string>();
  const term = filter && popup && query.trim().toLowerCase();
  const visible = term ? options.filter(o => [o.label, o.description, o.value].some(s => s?.toLowerCase().includes(term))) : options;
  const active = filter && popup ? visible.find(o => !o.disabled && o.value === cursor) ?? visible.find(o => !o.disabled) : undefined;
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
    const placement = menuPlacement(button);
    if (filter) {
      setQuery("");
      setCursor(selectedValue);
    }
    setPopup({
      container: placement.container ?? button.ownerDocument.body,
      label: fieldLabel(button),
      shell: placement.surface === "shell"
    });
  }
  if (disabled && popup) setPopup(null);
  usePopover(expanded, list, reason => {
    if (reason === "escape") close();
    else setPopup(null);
  }, trigger);
  useLayoutEffect(() => {
    if (!expanded || !list.current) return;
    const popup = list.current;
    search.current = { text: "", at: 0 };
    const input = popup.querySelector("input");
    if (input) {
      input.focus({ preventScroll: true });
      return;
    }
    focusChoice(popup, popup.querySelector<HTMLElement>(enabledOption + '[aria-selected="true"]')
      ?? popup.querySelector<HTMLElement>(enabledOption));
  }, [expanded]);
  function revealActive() {
    list.current?.querySelector('[data-highlighted]')?.scrollIntoView?.({ block: "nearest" });
  }
  useLayoutEffect(() => {
    if (active?.value !== undefined) revealActive();
  }, [active?.value, query]);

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
    if (filter) {
      if (key === "Escape" || key === "Tab") {
        if (key === "Escape") event.preventDefault();
        close();
      } else if (key === "Enter" && current instanceof HTMLInputElement) {
        event.preventDefault();
        if (active) { close(); choose(active.value); }
      } else if (key === "ArrowDown" || key === "ArrowUp") {
        event.preventDefault();
        const enabled = visible.filter(o => !o.disabled);
        if (enabled.length) {
          const i = enabled.findIndex(o => o === active);
          setCursor(enabled[(i + enabled.length + (key === "ArrowUp" ? -1 : 1)) % enabled.length]!.value);
        }
      }
      return;
    }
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

  const renderOption = (option: SelectOption, index: number) => <div aria-selected={option.value === selectedValue} aria-disabled={option.disabled}
    id={filter ? listId + "-" + index : undefined} data-highlighted={active === option || undefined}
    className={menu.item} data-disabled={option.disabled || undefined} data-indented={option.indented || undefined} data-value={option.value} key={option.value}
    onPointerDown={(event) => { if (option.disabled || filter && event.pointerType === "mouse") event.preventDefault(); }}
    onPointerMove={(event) => {
      if (!option.disabled && event.pointerType === "mouse") {
        if (filter) setCursor(option.value);
        else event.currentTarget.focus({ preventScroll: true });
      }
    }}
    onClick={(event) => { if (!option.disabled) close(event.currentTarget); }}
    role="option" tabIndex={-1}>
    <span>{option.label}{option.description && <small className={styles.description}>{option.description}</small>}</span>
    {option.value === selectedValue ? <span className={menu.check}><Check aria-hidden="true" /></span> : null}
  </div>;
  const listProps = { "aria-label": popup?.label, "aria-labelledby": props["aria-labelledby"], id: listId, role: "listbox" };
  const changeQuery = (text: string) => { setQuery(text); setCursor(undefined); };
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
      <span className={styles.value}>{selected?.shortLabel ?? selected?.label ?? placeholder}</span>
      {props["aria-busy"] === true || props["aria-busy"] === "true"
        ? <span className={styles.busyIcon}><DelayedSpinner fallback={<ChevronDown />} /></span>
        : <ChevronDown aria-hidden="true" className={styles.icon} />}
    </button>
    {popup && createPortal(
      <Popper.Root>
        <Popper.Anchor virtualRef={popupAnchor ?? trigger} />
        <Popper.Content align="start" {...(!filter && listProps)} updatePositionStrategy={popupAnchor ? "always" : "optimized"}
          onPlaced={filter ? revealActive : undefined}
          className={classNames(popoverSurface, menu.popup, styles.popup, options.length >= 64 && styles.large, popupClassName)} collisionPadding={10}
          data-surface={popup.shell ? "shell" : undefined} data-state="open"
          onKeyDown={navigate} ref={list} sideOffset={sideOffset} tabIndex={-1}>
          {filter ? <>
            <SearchInput aria-label={filter.label} placeholder={filter.label} role="combobox" autoComplete="off" name={filter.name}
              aria-controls={listId} aria-expanded aria-autocomplete="list" controlSize="small" value={query}
              aria-activedescendant={active ? listId + "-" + visible.indexOf(active) : undefined}
              onChange={event => changeQuery(event.currentTarget.value)}
              onKeyDown={event => { if (event.key === "Escape" && !event.nativeEvent.isComposing) event.preventDefault(); }}
              clearAction={{ label: filter.clear, onClear: () => changeQuery("") }} />
            <div {...listProps} className={styles.results}>{visible.map(renderOption)}</div>
            {!visible.length && <div className={menu.label} role="status">{filter.empty}</div>}
          </> : options.map(renderOption)}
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
