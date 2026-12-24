"use client";

import type { KeyboardEvent, ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Grid2X2 } from "lucide-react";
import { HeaderPopover, HeaderPopoverTrigger } from "./HeaderPopover";
import styles from "./ProductLauncher.module.css";

const panelId = "global-product-launcher";

export function ProductMenu({ onOpenChange, open, children, compact }: {
  onOpenChange(open: boolean): void;
  open: boolean;
  compact?: boolean;
  children(close: () => void, navigate: () => void): ReactNode;
}) {
  const t = useTranslations("ServiceDirectory");
  const triggerId = panelId + "-trigger";

  function closeAndRestoreFocus() {
    onOpenChange(false);
    document.getElementById(triggerId)?.focus();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      if (compact) closeAndRestoreFocus();
      return;
    }
    if (event.key !== "Tab") return;
    const controls = Array.from(event.currentTarget.querySelectorAll<HTMLElement>('input, button:not([disabled]):not([tabindex="-1"]), a[href]:not([tabindex="-1"])'));
    const first = controls[0];
    const last = controls[controls.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
    if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
  }

  return (
    <div className={styles.root}>
      <HeaderPopoverTrigger
        aria-label={t(open ? "close" : "open")}
        icon={<Grid2X2 />}
        label={t("title")}
        onClick={() => {
          if (open) {
            closeAndRestoreFocus();
            return;
          }
          onOpenChange(true);
        }}
        open={open}
        panelId={panelId}
        id={triggerId}
        tabIndex={open ? -1 : undefined}
        title={t(open ? "close" : "open")}
      />
      {open ? (
        <HeaderPopover align="start" id={panelId} label={t("dialog")} modal onKeyDown={handleKeyDown} size={compact ? "compact" : "catalog"}>
          {children(closeAndRestoreFocus, () => onOpenChange(false))}
        </HeaderPopover>
      ) : null}
    </div>
  );
}
