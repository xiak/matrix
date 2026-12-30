"use client";

import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode, type RefObject } from "react";
import { X } from "lucide-react";
import { Button } from "../button/Button";
import { FormActions } from "../form/FormActions";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./Dialog.module.css";

const interactive = 'button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex="0"]';

function tabbableFields(panel: HTMLElement) {
  return Array.from(panel.querySelectorAll<HTMLElement>(interactive))
    .filter(item => item.tabIndex >= 0 && !item.closest('[hidden], [inert], [aria-hidden="true"]') && (item.checkVisibility?.({ visibilityProperty: true }) ?? true));
}

function containTab(event: KeyboardEvent<HTMLElement>) {
  if (event.key !== "Tab" || event.defaultPrevented) return;
  const fields = tabbableFields(event.currentTarget);
  const first = fields[0];
  const last = fields.at(-1);
  if (!first || !last) return;
  const current = event.currentTarget.ownerDocument.activeElement;
  if (event.shiftKey && (current === first || !fields.includes(current as HTMLElement))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && current === last) {
    event.preventDefault();
    first.focus();
  }
}

// Keep the same form subtree as a desktop panel becomes a mobile drawer.
// Inert only its sibling branches. Native showModal() can still present
// a confirmation above the drawer and owns focus until it closes.
export function Drawer({ active, label, side = "end", onDismiss, children }: {
  active: boolean;
  label: string;
  side?: "start" | "end";
  onDismiss(): void;
  children: ReactNode;
}) {
  const boundary = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const node = boundary.current;
    if (!active || !node) return;
    const previous = node.ownerDocument.activeElement;
    const disabled: HTMLElement[] = [];
    for (let branch: HTMLElement = node; branch.parentElement && branch !== node.ownerDocument.body; branch = branch.parentElement) {
      for (const sibling of branch.parentElement.children) {
        if (sibling === branch || !(sibling instanceof HTMLElement) || sibling.matches("script, style, link, dialog, [inert]")) continue;
        sibling.setAttribute("inert", "");
        disabled.push(sibling);
      }
    }
    if (!node.contains(previous)) (tabbableFields(node)[0] ?? node).focus({ preventScroll: true });
    return () => {
      for (const item of disabled) item.removeAttribute("inert");
      if (previous instanceof HTMLElement && previous.isConnected && !node.contains(previous)) previous.focus({ preventScroll: true });
    };
  }, [active]);

  return <div ref={boundary} className={styles.drawer} data-drawer-side={active ? side : undefined}
    role={active ? "dialog" : undefined} tabIndex={active ? -1 : undefined} aria-modal={active || undefined} aria-label={active ? label : undefined}
    onClick={event => { if (active && event.target === event.currentTarget) onDismiss(); }}
    onKeyDown={event => {
      if (!active || event.defaultPrevented || event.nativeEvent.isComposing) return;
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onDismiss();
      }
      if (event.key === "Tab") containTab(event);
    }}>{children}</div>;
}

export function Dialog({ open, title, closeLabel, onClose, busy = false, loading, size = "default", placement = "center", headerActions, children, footer, fallbackFocusRef }: {
  open: boolean;
  title: string;
  closeLabel: string;
  onClose(): void;
  busy?: boolean;
  /** Initial data read, independent of opening and mutation locking. The label is localized by the caller. */
  loading?: string;
  placement?: "center" | "end";
  headerActions?: ReactNode;
  /** Wide reviews share the same focus, loading and responsive shell. */
  size?: "default" | "wide";
  children: ReactNode;
  footer?: ReactNode;
  /** Used when a triggering popup has unmounted while this dialog opens. */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const id = useId();
  useEffect(() => {
    const element = dialog.current;
    if (!element || !open) return;
    const previous = document.activeElement;
    const fallback = fallbackFocusRef?.current;
    element.showModal();
    titleRef.current?.focus();
    return () => {
      element.close();
      if (previous instanceof HTMLElement && previous.isConnected && previous !== document.body) previous.focus({ preventScroll: true });
      else if (fallback?.isConnected) fallback.querySelector<HTMLElement>('h2[tabindex], input, button, [tabindex="0"]')?.focus();
    };
  }, [open, fallbackFocusRef]);
  return <dialog aria-labelledby={id} aria-busy={busy} className={styles.dialog} data-size={size} data-placement={placement} onCancel={(event) => {
    event.preventDefault();
    event.stopPropagation();
    if (!busy) onClose();
  }} onClickCapture={event => {
    // Reserve the current height only while a header refresh replaces the body with loading content.
    const target = event.target;
    const node = event.currentTarget;
    if (target instanceof Element && target.closest("dialog") === node && target.closest("header [data-refresh]")) {
      node.style.setProperty("--refresh-height", node.getBoundingClientRect().height + "px");
    }
  }} onKeyDown={(event) => {
    // Modal keyboard interaction must not invoke global console shortcuts.
    event.stopPropagation();
    containTab(event);
  }} ref={dialog}>
    {open ? <>
      <header className={styles.header}>
        <h2 id={id} ref={titleRef} tabIndex={-1}>{title}</h2>
        {headerActions}
        <Button aria-label={closeLabel} disabled={busy} iconOnly onClick={onClose} variant="ghost"><X aria-hidden="true" /></Button>
      </header>
      <div className={styles.body}>
        {loading ? <div className={styles.loading} role="status" aria-live="polite" aria-atomic="true">
          <span>{loading}</span><Skeleton /><Skeleton /><Skeleton />
        </div> : children}
      </div>
      {!loading && footer ? <FormActions layout="dialog">{footer}</FormActions> : null}
    </> : null}
  </dialog>;
}
