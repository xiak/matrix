import { Slot } from "@radix-ui/react-slot";
import { forwardRef, memo, type ComponentPropsWithoutRef, type ReactNode, type Ref, type TableHTMLAttributes } from "react";
import { classNames } from "../utils";
import styles from "./Table.module.css";
import { Checkbox } from "../choice/Choice";
import { Skeleton } from "../skeleton/Skeleton";

// Native table semantics keep rich feature cells, column headers and links
// accessible. The shared scroll boundary owns density, focus and overflow.
function TableRoot({ children, className, mobileLayout = "scroll", viewportRef, ...props }: TableHTMLAttributes<HTMLTableElement> & { "aria-label": string; mobileLayout?: "scroll" | "stack" | "grid"; viewportRef?: Ref<HTMLDivElement> }) {
  return <div aria-label={props["aria-label"]} className={styles.viewport} ref={viewportRef} role="region" tabIndex={0}>
    <table {...props} className={classNames(styles.table, className)} data-mobile-layout={mobileLayout}>{children}</table>
  </div>;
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

const PrimaryAction = forwardRef<HTMLButtonElement, ComponentPropsWithoutRef<"button"> & { asChild?: boolean }>(function PrimaryAction(
  { asChild = false, className, type = "button", ...props },
  ref
) {
  const Element = asChild ? Slot : "button";
  return <Element {...props} className={classNames(styles.primaryAction, className)} ref={ref} type={asChild ? undefined : type} />;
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

function sameValues<T>(left?: readonly T[], right?: readonly T[]) {
  return left === right || (left?.length === right?.length && !!left && left.every((value, i) => value === right?.[i]));
}

// Static labels survive live reads, filters and pagination. Custom headers
// (sorting and selection controls) still use native thead children.
const Head = memo(function Head({ labels }: { labels: readonly string[] }) {
  return <thead><tr>{labels.map((label, i) => <th scope="col" key={i}>{label}</th>)}</tr></thead>;
}, (a, b) => sameValues(a.labels, b.labels));

function LoadingRows({ columns, rows = 4 }: { columns: number; rows?: number }) {
  return <>{Array.from({ length: rows }, (_, row) => <tr aria-hidden="true" className={styles.loadingRow} key={row}>
    {Array.from({ length: columns }, (_, column) => <td key={column}>
      <Skeleton className={classNames(styles.loadingCell, column === 0 && styles.loadingPrimary)} />
      {column === 0 ? <Skeleton className={styles.loadingCaption} /> : null}
    </td>)}
  </tr>)}</>;
}

export const Table = Object.assign(TableRoot, { Footer, Head, Identifier, LoadingRows, PrimaryAction });

export function TableSelectionCell({ header, id, label, checked, disabled, onChange, "aria-describedby": describedBy }: { header?: boolean; id?: string; label: string; checked: boolean | "mixed"; disabled?: boolean; "aria-describedby"?: string; onChange(checked: boolean): void }) {
  const Cell = header ? "th" : "td";
  return <Cell scope={header ? "col" : undefined} className={styles.selectionCell}><Checkbox id={id} aria-label={label} title={label} aria-describedby={describedBy} checked={checked === true} aria-checked={checked} disabled={disabled} ref={(input) => { if (input) input.indeterminate = checked === "mixed"; }} onChange={(event) => onChange(event.target.checked)}>{header ? <span className={styles.mobileSelectionLabel}>{label}</span> : null}</Checkbox></Cell>;
}
