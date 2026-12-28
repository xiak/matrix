"use client";

import { useEffectEvent, useLayoutEffect, type RefObject } from "react";
import styles from "./Popover.module.css";

// Anchored panels do not own a mask or lock their surroundings. A pointer or
// Tab is already moving focus elsewhere. Only Escape returns it to the anchor.
export function usePopover(open: boolean, panel: RefObject<HTMLElement | null>,
  dismiss: (reason: "escape" | "outside") => void, anchor?: RefObject<HTMLElement | null>) {
  const close = useEffectEvent(dismiss);
  useLayoutEffect(() => {
    const node = panel.current;
    if (!open || !node) return;
    const owner = node.ownerDocument;
    const outside = (event: Event) => {
      if (event.target instanceof Node && !node.contains(event.target) && !anchor?.current?.contains(event.target)) close("outside");
    };
    function keydown(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.isComposing || event.defaultPrevented) return;
      event.preventDefault();
      close("escape");
    }
    owner.addEventListener("pointerdown", outside, true);
    owner.addEventListener("focusin", outside, true);
    owner.addEventListener("keydown", keydown);
    return () => {
      owner.removeEventListener("pointerdown", outside, true);
      owner.removeEventListener("focusin", outside, true);
      owner.removeEventListener("keydown", keydown);
    };
  }, [open, panel, anchor]);
}

export const popoverSurface = styles.surface;

// A portalled control stays in the same focus boundary and keeps following
// the trigger's theme even if the user changes it with the menu open.
export function menuPlacement(trigger: HTMLElement | null) {
  return {
    container: trigger?.closest<HTMLElement>("dialog, [data-drawer-side], [data-popover-root]") ?? undefined,
    surface: trigger?.closest('[data-surface="shell"]') ? "shell" : undefined
  };
}

export const touchDismiss = styles.touchDismiss;
