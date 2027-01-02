"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { createPortal } from "react-dom";
import * as Popper from "@radix-ui/react-popper";
import { Check, Copy, IdCard } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button } from "../button/Button";
import styles from "./UserReference.module.css";

export type UserReferenceProps = {
  userId: string;
  username?: string;
  /** Disambiguates repeated names, e.g. the author and requester of one release. */
  label?: string;
  /** Place beside a username that already navigates to a user detail page. */
  iconOnly?: boolean;
  /** Keep distinguishing suffixes visible in a narrow owner column. */
  wrap?: boolean;
};

// Render only the identity supplied by the caller's authorized view. A stale
// popup (including a pending copy result) must not survive an identity change.
export function UserReference(props: UserReferenceProps) {
  return <Reference key={JSON.stringify([props.userId, props.username])} {...props} />;
}

function Reference({ userId, username, label, iconOnly, wrap }: UserReferenceProps) {
  const t = useTranslations("UserReference");
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const [container, setContainer] = useState<HTMLElement | null>(null);
  const name = username || t("unknown");
  const heading = label ? label + " · " + name : name;
  const title = t("view", { name: heading });
  function close() {
    setContainer(null);
    trigger.current?.focus({ preventScroll: true });
  }
  return <>
    <button type="button" ref={trigger} className={styles.trigger} data-icon={iconOnly || undefined} data-wrap={wrap || undefined}
      aria-label={title} title={title} aria-expanded={!!container} aria-haspopup="dialog"
      aria-controls={container ? id : undefined}
      onClick={(event) => {
        event.stopPropagation();
        const button = event.currentTarget;
        setContainer(container ? null : button.closest<HTMLElement>('dialog, [role="dialog"]') ?? button.ownerDocument.body);
      }}
      onKeyDown={(event) => {
        if (container && event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          close();
        }
      }}>
      {iconOnly ? <IdCard aria-hidden /> : <bdi>{username || t("viewId")}</bdi>}
    </button>
    {container && createPortal(<UserDetails id={id} trigger={trigger} heading={heading} userId={userId}
      dismiss={() => setContainer(null)} close={close} />, container)}
  </>;
}

function UserDetails({ id, userId, heading, trigger, dismiss, close }: {
  id: string; userId: string; heading: string; trigger: RefObject<HTMLButtonElement | null>;
  dismiss(): void; close(): void;
}) {
  const t = useTranslations("UserReference");
  const panel = useRef<HTMLDivElement>(null);
  const value = useRef<HTMLElement>(null);
  const copy = useRef<HTMLButtonElement>(null);
  const [result, setResult] = useState<"copy" | "copied" | "failed">("copy");
  useLayoutEffect(() => {
    const owner = trigger.current?.ownerDocument;
    if (!owner) return;
    function outside(event: Event) {
      if (event.target instanceof Node && !panel.current?.contains(event.target) && !trigger.current?.contains(event.target)) dismiss();
    }
    owner.addEventListener("pointerdown", outside, true);
    owner.addEventListener("focusin", outside, true);
    return () => {
      owner.removeEventListener("pointerdown", outside, true);
      owner.removeEventListener("focusin", outside, true);
    };
  }, [trigger, dismiss]);
  useLayoutEffect(() => { copy.current?.focus({ preventScroll: true }); }, []);
  useEffect(() => {
    if (result !== "copied") return;
    const timeout = setTimeout(() => setResult("copy"), 1800);
    return () => clearTimeout(timeout);
  }, [result]);
  async function copyId() {
    try {
      await navigator.clipboard.writeText(userId);
      setResult("copied");
    } catch {
      const code = value.current;
      if (code && code.ownerDocument.activeElement === copy.current) code.ownerDocument.getSelection()?.selectAllChildren(code);
      setResult("failed");
    }
  }
  return <Popper.Root>
    <Popper.Anchor virtualRef={trigger} />
    <Popper.Content ref={panel} className={styles.panel} id={id} role="dialog" aria-label={heading}
      align="start" collisionPadding={12} sideOffset={6} onClick={(event) => event.stopPropagation()}
      onKeyDown={(event) => {
        if (event.key !== "Escape" && event.key !== "Tab") return;
        // The portal has one tab stop. Continue from the trigger in document order.
        if (event.key === "Escape" || event.shiftKey) event.preventDefault();
        event.stopPropagation();
        close();
      }}>
      <bdi className={styles.heading}>{heading}</bdi>
      <div className={styles.actions}>
        <span>{t("userId")}</span>
        <Button ref={copy} size="small" variant="ghost" onClick={copyId}
          data-copied={result === "copied" || undefined} aria-describedby={id + "-value"}>
          {result === "copied" ? <Check aria-hidden /> : <Copy aria-hidden />}
          <span aria-live="polite">{t(result === "copied" ? "copied" : "copy")}</span>
        </Button>
      </div>
      <code ref={value} id={id + "-value"} dir="ltr">{userId}</code>
      {result === "failed" && <div className={styles.error} role="status">{t("failed")}</div>}
    </Popper.Content>
  </Popper.Root>;
}
