"use client";

import { forwardRef, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import * as Popper from "@radix-ui/react-popper";
import { CheckCircle2, Circle, Eye, EyeOff } from "lucide-react";
import { menuPlacement, popoverSurface } from "../popover/Popover";
import { classNames } from "../utils";
import { Input, type InputProps } from "./Input";
import styles from "./PasswordInput.module.css";

type Guidance = {
  title: string;
  counter: string;
  items: readonly { key: string; label: string; met: boolean }[];
  metLabel: string;
  pendingLabel: string;
  notice?: string;
};

export type PasswordInputProps = Omit<InputProps, "type"> & {
  showLabel: string;
  hideLabel: string;
  capsLockLabel: string;
  guidance?: Guidance;
};

export const PasswordInput = forwardRef<HTMLInputElement, PasswordInputProps>(function PasswordInput(
  { showLabel, hideLabel, capsLockLabel, guidance, disabled, onKeyUp, onKeyDown, onBlur, onFocus, onClick,
    "aria-describedby": describedBy, ...props }, ref
) {
  const [revealed, setRevealed] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const capsId = useId();
  const rulesId = useId();
  const anchor = useRef<HTMLDivElement>(null);
  const [popup, setPopup] = useState<{ container: HTMLElement; surface?: string; footerHeight: number } | null>(null);
  const open = Boolean(popup && guidance && !disabled);
  function show(input: HTMLInputElement) {
    if (!guidance || popup || input.matches(":disabled")) return;
    const { container, surface } = menuPlacement(input);
    // The page wizard pins its actions over the viewport. Reserve that strip
    // when Popper chooses a side so the last input never covers Next.
    const footer = input.form?.querySelector(":scope > footer");
    const footerHeight = footer?.getBoundingClientRect().height ?? 0;
    setPopup({ container: container ?? input.ownerDocument.body, surface, footerHeight });
  }
  const caps = capsLock && !disabled ? <span className={styles.hint} id={capsId} role="status">{capsLockLabel}</span> : null;
  return (
    <div className={styles.field}>
      <div className={styles.control} ref={anchor}>
        <Input {...props} aria-describedby={[describedBy, open && rulesId, caps && capsId].filter(Boolean).join(" ") || undefined}
          disabled={disabled} onBlur={(event) => { setPopup(null); setCapsLock(false); onBlur?.(event); }}
          onFocus={event => { show(event.currentTarget); onFocus?.(event); }}
          onClick={event => { show(event.currentTarget); onClick?.(event); }}
          onKeyDown={event => {
            onKeyDown?.(event);
            if (open && event.key === "Escape" && !event.nativeEvent.isComposing && !event.defaultPrevented) {
              event.preventDefault();
              event.stopPropagation();
              setPopup(null);
            }
          }}
          onKeyUp={(event) => { setCapsLock(event.getModifierState("CapsLock")); onKeyUp?.(event); }}
          ref={ref} type={revealed ? "text" : "password"} />
        <button aria-label={revealed ? hideLabel : showLabel} aria-pressed={revealed} className={styles.toggle}
          disabled={disabled} onMouseDown={event => event.preventDefault()}
          onClick={() => setRevealed(!revealed)} type="button">
          {revealed ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
        </button>
      </div>
      {open && popup && guidance ? createPortal(
        <Popper.Root>
          <Popper.Anchor virtualRef={anchor} />
          <Popper.Content role="tooltip" id={rulesId} align="start" sideOffset={8}
            side={popup.footerHeight ? "bottom" : "top"}
            collisionPadding={{ top: 10, right: 10, bottom: popup.footerHeight + 10, left: 10 }}
            hideWhenDetached data-surface={popup.surface} className={classNames(popoverSurface, styles.rules)}>
            <div className={styles.heading}><strong>{guidance.title}</strong><span>{guidance.counter}</span></div>
            <ul aria-live="polite">
              {guidance.items.map(({ key, label, met }) => <li key={key} data-met={met || undefined}>
                {met ? <CheckCircle2 aria-hidden="true" /> : <Circle aria-hidden="true" />}
                <span className={styles.sr}>{met ? guidance.metLabel : guidance.pendingLabel} </span>{label}
              </li>)}
            </ul>
            {guidance.notice && <div className={styles.notice}>{guidance.notice}</div>}
            {caps}
          </Popper.Content>
        </Popper.Root>, popup.container
      ) : !guidance && caps}
    </div>
  );
});
