import { Slot } from "@radix-ui/react-slot";
import { Children, Fragment, cloneElement, createContext, forwardRef, isValidElement, memo, useContext, useEffect, useId, useRef, useState, type ComponentPropsWithoutRef, type ReactElement, type ReactNode, type Ref, type TableHTMLAttributes } from "react";
import { ChevronDown } from "lucide-react";
import { classNames } from "../utils";
import styles from "./Table.module.css";
import { Checkbox } from "../choice/Choice";
import { EmptyState } from "../empty-state/EmptyState";
import { Skeleton } from "../skeleton/Skeleton";

// Native table semantics keep rich feature cells, column headers and links
// accessible. The shared scroll boundary owns density, focus and overflow.
type CompactTrack = "main" | "summary" | "status" | "value" | "action" | "detail";
export type CompactTracks = readonly CompactTrack[];
const Tracks = createContext<CompactTracks | undefined>(undefined);

function TableRoot({ children, className, empty, variant, mobileLayout = "scroll", compact, viewportRef, placeholder = false, ...props }: TableHTMLAttributes<HTMLTableElement> & { "aria-label": string; empty?: ReactNode; variant?: "directory" | "comparison"; placeholder?: boolean; mobileLayout?: "scroll" | "stack" | "grid"; compact?: CompactTracks; viewportRef?: Ref<HTMLDivElement> }) {
  return <div aria-label={props["aria-label"]} className={styles.viewport} ref={viewportRef} role={placeholder ? undefined : "region"} tabIndex={placeholder ? undefined : 0}>
    <table {...props} className={classNames(styles.table, variant && styles[variant], className, compact && styles.adaptive)} data-mobile-layout={mobileLayout}>
      <Tracks.Provider value={compact}>{children}</Tracks.Provider>
    </table>
    <div className={styles.empty} aria-live="polite">{typeof empty === "string" && empty ? <EmptyState title={empty} /> : empty}</div>
  </div>;
}

type CellProps = ComponentPropsWithoutRef<"td"> & { "data-label"?: string; "data-track"?: string };
function rowCells(children: ReactNode): ReactElement<CellProps>[] {
  return Children.toArray(children).flatMap(child => {
    if (!isValidElement<CellProps>(child)) return [];
    return child.type === Fragment ? rowCells(child.props.children) : [child];
  });
}

// A portal can park an entire tbody offscreen without unmounting its rows.
// Reset only open disclosures, preserving the cached cells and selection.
const collapseEvent = "xiak:collapse-rows";
function collapseRows(body: HTMLTableSectionElement) {
  for (const item of body.querySelectorAll<HTMLDetailsElement>("details[open]")) item.open = false;
  body.dispatchEvent(new Event(collapseEvent));
}

// Column roles exclude the optional selection gutter. Keep the actual links,
// fields and buttons mounted once, including in a cached or portalled tbody.
function Row({ children, compact, header, detailLabel, ...props }: ComponentPropsWithoutRef<"tr"> & { compact?: CompactTracks; header?: boolean; detailLabel?: string }) {
  const inherited = useContext(Tracks);
  const tracks = compact ?? inherited;
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const id = useId();
  useEffect(() => {
    if (!open) return;
    const body = trigger.current?.closest("tbody");
    if (!body) return;
    const collapse = () => setOpen(false);
    body.addEventListener(collapseEvent, collapse);
    return () => body.removeEventListener(collapseEvent, collapse);
  }, [open]);
  if (!tracks) return <tr {...props}>{children}</tr>;
  const cells = rowCells(children);
  const selection = cells[0]?.type === TableSelectionCell || cells[0]?.props.className === styles.selectionCell;
  const offset = selection ? 1 : 0;
  const fields = tracks.flatMap((track, i) => track === "detail" ? [cells[i + offset]?.props["data-label"]] : []);
  const hasDetails = fields.length > 0;
  const side = tracks.find(track => track === "status" || track === "value" || track === "action");
  return <tr {...props} className={classNames(styles.adaptiveRow, props.className)}
    data-side={side} data-select={selection || undefined} data-disclosure={hasDetails || undefined}
    data-expanded={open || undefined} onKeyDown={event => {
      props.onKeyDown?.(event);
      if (!open || event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing) return;
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
      trigger.current?.focus();
    }}>
    {cells.map((cell, index) => {
      const track = tracks[index - offset];
      if (!track) return cell;
      const attrs = { "data-track": track, key: index };
      if (header || props["aria-hidden"] || !hasDetails) return cloneElement(cell, attrs);
      if (track === "main") return cloneElement(cell, attrs,
        cell.props.children,
        <button type="button" className={styles.disclosure} aria-expanded={open} ref={trigger}
          aria-label={detailLabel ?? fields.join(" · ")}
          aria-controls={tracks.flatMap((role, i) => role === "detail" ? [id + "-" + i] : []).join(" ")}
          onClick={event => { event.stopPropagation(); setOpen(value => !value); }}>
          <ChevronDown aria-hidden="true" />
        </button>);
      if (track === "detail") return cloneElement(cell, { ...attrs, id: id + "-" + (index - offset) },
        <div className={styles.detailValue}>{cell.props.children}</div>);
      return cloneElement(cell, attrs);
    })}
  </tr>;
}

// A table footer is part of the table composition, not a feature-owned card
// layout. Keeping the surface here gives every directory the same divider,
// spacing and primary pagination row while allowing a truthful secondary note.
function Footer({ className, children, note, ...props }: ComponentPropsWithoutRef<"div"> & { note?: ReactNode }) {
  return <div className={classNames(styles.footer, className)} {...props}>
    <div className={styles.footerMain}>{children}</div>
    {note ? <div className={styles.footerNote}>{note}</div> : null}
  </div>;
}

const PrimaryAction = forwardRef<HTMLButtonElement, ComponentPropsWithoutRef<"button"> & { asChild?: boolean; stacked?: boolean }>(function PrimaryAction(
  { asChild = false, stacked = false, className, type = "button", children, ...props },
  ref
) {
  const Element = asChild ? Slot : "button";
  // A policy or role name can wrap at a word boundary without changing its
  // accessible name or putting invisible characters in the copied identifier.
  const name = !asChild && typeof children === "string" && /[a-z0-9][A-Z]/.test(children) ? children : undefined;
  return <Element aria-label={name} {...props} data-text-link="" className={classNames(styles.primaryAction, stacked && styles.stackedAction, className)} ref={ref} type={asChild ? undefined : type}>
    {name ? <span className={styles.actionName}>{name.split(/(?<=[a-z0-9])(?=[A-Z])/).map((word, i) =>
      <Fragment key={i}>{i > 0 && <wbr />}{word}</Fragment>)}</span> : children}
  </Element>;
});

function Identifier({ value }: { value: string }) {
  if (value.length <= 20) return <code className={styles.shortIdentifier}>{value}</code>;
  return <details className={styles.identifier}>
    <summary aria-label={value} title={value}>
      <code><span>{value.slice(0, 8)}</span>…{value.slice(-6)}</code>
    </summary>
    <code>{value}</code>
  </details>;
}

export type TableCellShape = "text" | "identity" | "date" | "status" | "number" | "action" | "selection" | "avatar";
type FoldAt = "compact" | "narrow";
type Column = { label: string; shape: TableCellShape; compact?: CompactTrack; foldAt?: FoldAt; extraLineAt?: FoldAt };

function sameValues<T>(left?: readonly T[], right?: readonly T[]) {
  return left === right || (left?.length === right?.length && !!left && left.every((value, i) => value === right?.[i]));
}

// Static labels survive live reads, filters and pagination. Custom headers
// (sorting and selection controls) still use native thead children.
const Head = memo(function Head({ labels, folds }: { labels: readonly string[]; folds?: readonly (FoldAt | undefined)[] }) {
  return <thead><Row header>{labels.map((label, i) => <th scope="col" key={i} data-fold-at={folds?.[i]}>{label}</th>)}</Row></thead>;
}, (a, b) => sameValues(a.labels, b.labels) && sameValues(a.folds, b.folds));

function LoadingCell({ shape, extraLineAt }: { shape: TableCellShape; extraLineAt?: FoldAt }) {
  if (shape === "selection") return <Skeleton shape="icon" className={styles.loadingSelection} />;
  if (shape === "status") return <Skeleton shape="badge" />;
  if (shape === "number") return <Skeleton shape="number" />;
  if (shape === "avatar") return <span className={styles.loadingAvatar}><Skeleton shape="avatar" /><Skeleton /></span>;
  if (shape === "date") return <Skeleton className={styles.loadingDate} />;
  if (shape === "action") return <Skeleton className={styles.loadingAction} />;
  return <div className={styles.loadingCell}>
    <Skeleton />
    {shape === "identity" && <Skeleton shape="caption" />}
    {extraLineAt && <Compact at={extraLineAt}><Skeleton shape="caption" className={styles.loadingExtra} /></Compact>}
  </div>;
}

type LoadingRowsProps = {
  columns: readonly TableCellShape[];
  labels?: readonly string[];
  folds?: readonly (FoldAt | undefined)[];
  extraLines?: readonly (FoldAt | undefined)[];
  rows?: number;
};

// Keep native cells, column sizing and selection gutters at every width.
// Keys are stable across reads but distinct from business row identifiers.
const LoadingRows = memo(function LoadingRows({ columns, rows = 4, labels, folds, extraLines }: LoadingRowsProps) {
  return <>{Array.from({ length: rows }, (_, row) => <Row aria-hidden="true" className={styles.loadingRow} key={row}>
    {columns.map((shape, column) => <td key={column} className={shape === "selection" ? styles.selectionCell : undefined}
      data-shape={shape} data-label={labels?.[column] || undefined} data-fold-at={folds?.[column]}>
      <LoadingCell shape={shape} extraLineAt={extraLines?.[column]} />
    </td>)}
  </Row>)}</>;
}, (a, b) => a.rows === b.rows &&
  sameValues(a.columns, b.columns) && sameValues(a.labels, b.labels) &&
  sameValues(a.folds, b.folds) && sameValues(a.extraLines, b.extraLines));

// Bind the same tracks to the header, skeleton and native body cells. Only the
// table container decides when to fold, including in drawers and split panes.
function columns<Key extends string>(definition: Record<Key, Column>) {
  const keys = Object.keys(definition) as Key[];
  const labels = keys.map(key => definition[key].label);
  const folds = keys.map(key => definition[key].foldAt);
  const shapes = keys.map(key => definition[key].shape);
  const extraLines = keys.map(key => definition[key].extraLineAt);
  return {
    compact: keys.some(key => definition[key].compact)
      ? keys.map(key => definition[key].compact ?? "detail") : undefined,
    head: <Head labels={labels} folds={folds} />,
    cell(key: Key) {
      const { label, shape, foldAt } = definition[key];
      return { "data-label": label, "data-shape": shape, "data-fold-at": foldAt };
    },
    loadingRows: (rows: number) => <LoadingRows columns={shapes} labels={labels} folds={folds} extraLines={extraLines} rows={rows} />,
    count: keys.length
  };
}

function Compact({ at = "compact", children, fallback }: { at?: FoldAt; children: ReactNode; fallback?: ReactNode }) {
  return <>
    {fallback != null && <span data-fold-at={at}>{fallback}</span>}
    <span data-show-at={at}>{children}</span>
  </>;
}

export const Table = Object.assign(TableRoot, { columns, Compact, Row, collapseRows, Footer, Head, Identifier, LoadingRows, PrimaryAction });

export function TableSelectionCell({ header, id, label, checked, disabled, onChange, "aria-describedby": describedBy }: { header?: boolean; id?: string; label: string; checked: boolean | "mixed"; disabled?: boolean; "aria-describedby"?: string; onChange(checked: boolean): void }) {
  const Cell = header ? "th" : "td";
  return <Cell scope={header ? "col" : undefined} className={styles.selectionCell}><Checkbox id={id} aria-label={label} title={label} aria-describedby={describedBy} checked={checked === true} aria-checked={checked} disabled={disabled} ref={(input) => { if (input) input.indeterminate = checked === "mixed"; }} onChange={(event) => onChange(event.target.checked)}>{header ? <span className={styles.mobileSelectionLabel}>{label}</span> : null}</Checkbox></Cell>;
}
