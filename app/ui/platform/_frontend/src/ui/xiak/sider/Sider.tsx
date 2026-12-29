"use client";

import { Children, createContext, forwardRef, memo, useRef, useState, type ComponentPropsWithoutRef, type ReactElement, type ReactNode, type Ref } from "react";
import type { LucideIcon } from "lucide-react";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { menuPlacement, popoverSurface } from "../popover/Popover";
import { classNames } from "../utils";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./Sider.module.css";

// A product can contribute actions scoped to its mounted workspace. The
// surrounding shell owns the sidebar, disclosure, focus and route links.
export type SiderAction = {
  id: string;
  routeId?: string;
  label: string;
  icon: LucideIcon;
  group?: string;
  selected?: boolean;
  nested?: boolean;
  disabled?: boolean;
  pending?: boolean;
  dialog?: boolean;
  ref?: Ref<HTMLButtonElement>;
  onSelect(): void;
};
export type SiderMenu = { label: string; items: SiderAction[] };
const MenuContext = createContext<((menu: SiderMenu | null) => void) | null>(null);

function SiderRoot({ className, ...props }: ComponentPropsWithoutRef<"aside">) {
  return <aside className={classNames(styles.sider, className)} {...props} />;
}

function RailMenu({ className, ...props }: ComponentPropsWithoutRef<"nav">) {
  return <nav className={classNames(styles.rail, className)} {...props} />;
}

const ContextMenu = forwardRef<HTMLDivElement, ComponentPropsWithoutRef<"div">>(
  function ContextMenu({ className, ...props }, ref) {
    return <div className={classNames(styles.context, className)} ref={ref} {...props} />;
  }
);

// Both directions use the same button so pointer and keyboard focus stay put.
function Toggle({ collapsed, label, controls, onChange, className }: {
  collapsed: boolean; label: string; controls: string; onChange(collapsed: boolean): void; className?: string;
}) {
  return <button type="button" aria-controls={controls} aria-expanded={!collapsed} aria-label={label}
    className={classNames(styles.toggle, className)} onClick={() => onChange(!collapsed)}>
    <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
      <path d="M2.5 4h15M9 10h8.5M2.5 16h15M5.5 7l-3 3 3 3" />
    </svg>
    <span aria-hidden="true">{label}</span>
  </button>;
}

// A branch in an icon-only menu keeps its normal destination links.
function Flyout({ label, trigger, children }: { label: string; trigger: ReactElement; children: ReactNode }) {
  const anchor = useRef<HTMLButtonElement>(null);
  const [placement, setPlacement] = useState<ReturnType<typeof menuPlacement>>();
  return <Menu.Root modal={false} onOpenChange={open => setPlacement(open ? menuPlacement(anchor.current) : undefined)}>
    <Menu.Trigger asChild ref={anchor}>{trigger}</Menu.Trigger>
    <Menu.Portal container={placement?.container}>
      <Menu.Content aria-label={label} side="right" align="start" collisionPadding={8} sideOffset={8}
        className={classNames(styles.flyout, popoverSurface)} data-surface={placement?.surface}>
        <Menu.Label className={styles.flyoutLabel}>{label}</Menu.Label>
        {Children.map(children, child => child && <Menu.Item asChild>{child}</Menu.Item>)}
      </Menu.Content>
    </Menu.Portal>
  </Menu.Root>;
}

function ResizeHandle({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return (
    <div
      aria-hidden="true"
      className={classNames(styles.resizeHandle, className)}
      {...props}
    />
  );
}

// Anonymous geometry only. Never serialize menu labels or permissions in the shell.
const LoadingMenu = memo(function LoadingMenu({ className }: { className?: string }) {
  return <div aria-hidden="true" className={classNames(styles.loading, className)}>
    {[1, 2, 3].map((count, group) => <div key={group}>
      {group > 0 && <div className={styles.group}><Skeleton animated={false} shape="caption" /></div>}
      {Array.from({ length: count }, (_, index) => <div key={index} className={styles.item}>
        <Skeleton animated={false} shape="icon" /><Skeleton animated={false} />
      </div>)}
    </div>)}
  </div>;
});

export const Sider = Object.assign(SiderRoot, {
  MenuContext,
  RailMenu,
  Toggle,
  Flyout,
  LoadingMenu,
  ContextMenu,
  ResizeHandle
});
