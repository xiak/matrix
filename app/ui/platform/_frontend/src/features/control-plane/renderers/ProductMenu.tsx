"use client";

import type { KeyboardEvent, ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ChartNoAxesCombined, Database, DatabaseZap, GitBranch, Grid2X2, MessagesSquare, Package, ScrollText, ShieldCheck, Search, Table2 } from "lucide-react";
import { managedServiceProducts, type ManagedServiceProductId } from "../domain/managedServiceProduct";
import { HeaderPopover, HeaderPopoverTrigger, useHeaderPopover } from "./HeaderPopover";
import styles from "./ProductLauncher.module.css";

const productGlyphs = {
  repository: GitBranch, registry: Package, identity: ShieldCheck, database: Database, table: Table2, cache: DatabaseZap, search: Search,
  messages: MessagesSquare, logs: ScrollText, chart: ChartNoAxesCombined
};

export const managedProductIcons = Object.fromEntries(
  managedServiceProducts.map(({ id, glyph }) => [id, productGlyphs[glyph]])
) as Record<ManagedServiceProductId, typeof Database>;

const panelId = "global-product-launcher";

export function ProductMenu({ onOpenChange, open, children, compact }: {
  onOpenChange(open: boolean): void;
  open: boolean;
  compact?: boolean;
  children(close: () => void, navigate: () => void): ReactNode;
}) {
  const t = useTranslations("ServiceDirectory");
  const { root, trigger, closeAndRestoreFocus } = useHeaderPopover(Boolean(compact && open), onOpenChange);

  function handleKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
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
    <div ref={root} className={styles.root}>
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
        id={panelId + "-trigger"} ref={trigger}
        tabIndex={open && !compact ? -1 : undefined}
        title={t(open ? "close" : "open")}
      />
      {open ? (
        <HeaderPopover align={compact ? "end" : "start"} id={panelId} label={t("dialog")} onKeyDown={compact ? undefined : handleKeyDown} size={compact ? "compact" : "catalog"}>
          {children(closeAndRestoreFocus, () => onOpenChange(false))}
        </HeaderPopover>
      ) : null}
    </div>
  );
}
