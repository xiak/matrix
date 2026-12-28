"use client";

import { useLayoutEffect, useRef, type Ref } from "react";
import { Clock3 } from "lucide-react";
import { Alert, Badge, Button, type PageCommandsHandle } from "@ui/xiak";
import styles from "./RoleSelfService.module.css";

// A directory entry may disappear after an eligibility refresh. Focus its
// replacement only if the role ID still matches, otherwise return to the list.
export function useRoleNavigation(selectedId: string | undefined, active: boolean, directoryReady: boolean) {
  const reviewHeading = useRef<HTMLHeadingElement>(null);
  const activeHeading = useRef<HTMLHeadingElement>(null);
  const directoryHeading = useRef<HTMLHeadingElement>(null);
  const commands = useRef<PageCommandsHandle>(null);
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const origin = useRef<string | null>(null);

  useLayoutEffect(() => {
    if (selectedId) origin.current = selectedId;
    if (active) activeHeading.current?.focus();
    else if (selectedId) reviewHeading.current?.focus();
    else if (directoryReady && origin.current && directoryHeading.current) {
      const target = buttons.current.get(origin.current) ?? directoryHeading.current;
      origin.current = null;
      target.focus();
    }
  }, [active, directoryReady, selectedId]);

  const reviewButton = (id: string) => (node: HTMLButtonElement | null) => {
    if (node) buttons.current.set(id, node);
    else buttons.current.delete(id);
  };
  return { reviewHeading, activeHeading, directoryHeading, commands, reviewButton };
}

export function RoleChoice({ name, id, status, purpose, maximum, version, action, actionLabel, onReview, buttonRef }: {
  name: string; id: string; status: string; purpose?: string; maximum: string; version: string;
  action: string; actionLabel: string; onReview(): void; buttonRef: Ref<HTMLButtonElement>;
}) {
  return <li>
    <div className={styles.choiceName}><h3>{name}</h3><code>{id}</code></div>
    {purpose && <p>{purpose}</p>}
    <div className={styles.roleMeta}><span><Clock3 aria-hidden="true" />{maximum}</span><span>{version}</span></div>
    <Badge status="success">{status}</Badge>
    <Button aria-label={actionLabel} ref={buttonRef} onClick={onReview} variant="secondary">{action}</Button>
  </li>;
}

export function RoleExitConfirmation({ title, description, confirm, cancel, onConfirm, onCancel, busy = false }: {
  title: string; description: string; confirm: string; cancel: string; busy?: boolean;
  onConfirm(): void; onCancel(): void;
}) {
  const cancelButton = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const frame = requestAnimationFrame(() => cancelButton.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, []);
  return <Alert role="group" aria-label={title} className={styles.confirmation} status="warning" onKeyDown={(event) => {
    if (busy || event.key !== "Escape" || event.nativeEvent.isComposing || event.defaultPrevented) return;
    event.preventDefault();
    event.stopPropagation();
    onCancel();
  }}>
    <div><strong>{title}</strong><span>{description}</span></div>
    <div>
      <Button ref={cancelButton} disabled={busy} onClick={onCancel} size="small" variant="ghost">{cancel}</Button>
      <Button disabled={busy} onClick={onConfirm} size="small" variant="danger">{confirm}</Button>
    </div>
  </Alert>;
}
