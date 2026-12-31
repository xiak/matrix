"use client";

import { Children, createContext, forwardRef, Fragment, isValidElement, memo, useEffect, useId, useRef, useState, type ComponentPropsWithoutRef, type ReactElement, type ReactNode, type Ref } from "react";
import { ChevronRight, Clock3, type LucideIcon } from "lucide-react";
import { Slot, Slottable } from "@radix-ui/react-slot";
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
export type SiderMenu = {
  label: string;
  items: SiderAction[];
  outline?: (locale: string) => {
    planned?: string;
    sections: {
      id: string;
      icon: LucideIcon;
      label: string;
      group?: string;
      children: { label: string; action?: string }[];
    }[];
  };
};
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

// The host retains its router and leave guards. Only the middle of this column scrolls.
function Navigation({ header, compact, activeId, className, children, ...props }: ComponentPropsWithoutRef<"nav"> & {
  header?: ReactNode; compact?: boolean; activeId?: string;
}) {
  const scroll = useRef<HTMLDivElement>(null);
  const busy = props["aria-busy"];
  useEffect(() => {
    const container = scroll.current;
    if (!container) return;
    const active = container.querySelector<HTMLElement>("[data-branch-active=true], [aria-current=page]");
    if (!active) return;
    const item = active.closest<HTMLElement>("[data-section]") ?? active;
    const a = container.getBoundingClientRect();
    const b = item.getBoundingClientRect();
    if (b.top < a.top || b.height > a.height) container.scrollTop += b.top - a.top;
    else if (b.bottom > a.bottom) container.scrollTop += b.bottom - a.bottom;
  }, [activeId, compact, busy]);
  return <nav {...props} className={classNames(styles.navigation, className)} data-compact={compact || undefined}>
    {header}
    <div className={styles.navigationScroll} ref={scroll} data-outline-scroll=""
      onScroll={event => {
        // Fixed tooltips must follow their icons, without repainting all menu entries in React.
        const menu = event.currentTarget;
        menu.style.setProperty("--sider-scroll-offset", -menu.scrollTop + "px");
      }}>
      {children}
    </div>
  </nav>;
}

type ItemLabel = { label: string; icon: LucideIcon; count?: number };

function Label({ icon: Icon, label, count }: ItemLabel) {
  return <><span className={styles.rowIcon}><Icon aria-hidden="true" /></span>
    <span className={styles.rowLabel}>{label}</span>
    {typeof count === "number" && <em>{count}</em>}
  </>;
}

// The slotted element remains the only focus target, including for a router link.
function Item({ children, back, ...label }: ItemLabel & { children: ReactElement; back?: boolean }) {
  return <Slot className={classNames(styles.row, back && styles.back)}>
    <Label {...label} />
    <Slottable>{children}</Slottable>
  </Slot>;
}

type BranchProps = ItemLabel & {
  id: string;
  active?: boolean;
  compact: boolean;
  expanded: boolean;
  onExpandedChange(expanded: boolean): void;
  children: ReactNode;
  title?: string;
  navigationLabel?: string;
  planned?: { label: string; items: string[] };
};

function Branch({ id, active, compact, expanded, onExpandedChange, children, title, navigationLabel, planned, label, icon, count }: BranchProps) {
  const trigger = useRef<HTMLButtonElement>(null);
  const panelId = useId();
  const hasLinks = Children.toArray(children).length > 0;
  const name = !hasLinks && planned ? label + " · " + planned.label : label;
  const later = planned?.items.map(text => <button key={text} type="button" disabled
    aria-label={text + " · " + planned.label} className={styles.child}>{text}</button>);
  if (compact) return <Flyout label={name} trigger={
    <button className={styles.row} type="button" data-section={id} data-branch-active={active || undefined}
      data-selected={active || undefined} aria-label={name}><Label label={label} icon={icon} count={count} /></button>
  }>{children}{hasLinks && planned && <button type="button" className={styles.flyoutNote} disabled>
    <Clock3 aria-hidden="true" />{planned.label}
  </button>}{later}</Flyout>;

  const Panel = navigationLabel ? "nav" : "div";
  return <div data-section={id} className={styles.branch} data-active={active || undefined}
    onKeyDown={event => {
      if (!expanded || (event.key !== "Escape" && event.key !== "ArrowLeft")) return;
      event.stopPropagation();
      event.preventDefault();
      trigger.current?.focus();
      onExpandedChange(false);
    }}>
    <button type="button" className={styles.row} ref={trigger} aria-expanded={expanded}
      aria-controls={expanded ? panelId : undefined} title={title}
      data-branch-active={active || undefined} data-selected={active && !expanded || undefined} aria-label={name}
      onClick={() => {
        onExpandedChange(!expanded);
        if (!expanded) requestAnimationFrame(() => trigger.current?.parentElement?.scrollIntoView?.({ block: "nearest" }));
      }}
      onKeyDown={event => {
        if (event.key === "ArrowRight" && !expanded) { event.preventDefault(); event.currentTarget.click(); }
      }}>
      <Label label={label} icon={icon} count={count} />
      <ChevronRight aria-hidden="true" className={styles.chevron} />
    </button>
    {expanded && <Panel role={navigationLabel ? undefined : "group"} aria-label={navigationLabel ?? label} id={panelId} className={styles.children}>
      {Children.map(children, child => child && <Slot className={styles.child}>{child}</Slot>)}
      {planned && (!hasLinks ? <><span className={styles.divider}>{planned.label}</span>{later}</>
        : <details className={styles.queue}>
          <summary className={styles.child}><ChevronRight aria-hidden="true" />{planned.label} · {planned.items.length}</summary>
          {later}
        </details>)}
    </Panel>}
  </div>;
}

type MenuItemsProps = {
  menu: SiderMenu;
  locale: string;
  compact: boolean;
  renderAction(action: SiderAction, childLabel?: string): ReactElement;
};

function MenuItems({ menu, locale, compact, renderAction }: MenuItemsProps) {
  const outline = menu.outline?.(locale);
  const bindings = new Map(menu.items.map(item => [item.id, item]));
  // Only a live contribution can supply an action. A missing action is never a planned item.
  const sections = outline?.sections.map(section => ({
    ...section,
    children: section.children.filter(({ action }) => action === undefined ? outline.planned : bindings.has(action))
  })).filter(section => section.children.length);
  const selected = menu.items.find(item => item.selected)?.id;
  const current = selected && sections?.find(section => section.children.some(child => child.action === selected))?.id;
  const [open, setOpen] = useState(current);
  const [lastPage, setLastPage] = useState(selected);
  if (selected !== lastPage) {
    setLastPage(selected);
    if (current) setOpen(current);
  }
  if (!outline || !sections) return menu.items.map((item, index) => <Fragment key={item.id}>
    {item.group && item.group !== menu.items[index - 1]?.group && <p>{item.group}</p>}
    <Item icon={item.icon} label={item.label}>{renderAction(item)}</Item>
  </Fragment>);
  return sections.map(({ id, icon, label, group, children }, index) => {
    const future = children.filter(child => child.action === undefined).map(child => child.label);
    return <Fragment key={id}>
      {group !== sections[index - 1]?.group && (group ? <p>{group}</p> : <hr />)}
      <Branch id={id} icon={icon} label={label} active={current === id} compact={compact}
        expanded={open === id} onExpandedChange={next => setOpen(next ? id : undefined)}
        planned={outline.planned && future.length ? { label: outline.planned, items: future } : undefined}>
        {children.flatMap(child => {
          const action = child.action && bindings.get(child.action);
          return action ? [renderAction(action, child.label)] : [];
        })}
      </Branch>
    </Fragment>;
  });
}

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
        {Children.map(children, child => child && <Menu.Item asChild className={styles.child}
          disabled={isValidElement<{ disabled?: boolean }>(child) && child.props.disabled}>{child}</Menu.Item>)}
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
  Navigation,
  Item,
  Branch,
  MenuItems,
  Toggle,
  LoadingMenu,
  ContextMenu,
  ResizeHandle
});
