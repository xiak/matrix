import type { HTMLAttributes, ReactNode } from "react";
import { LoaderCircle } from "lucide-react";
import { classNames } from "../utils";
import styles from "./Progress.module.css";

/** Decorative indicator. The containing status or button provides the name. */
export function Spinner() {
  return <LoaderCircle aria-hidden="true" className={styles.spinner} />;
}

export function Progress({ className, value, max = 100, ...props }: Omit<HTMLAttributes<HTMLElement>, "children" | "role" | "aria-valuenow" | "aria-valuemin" | "aria-valuemax"> & { "aria-label": string; value?: number; max?: number }) {
  if (value === undefined) return <span {...props} role="progressbar" className={classNames(styles.progress, styles.indeterminate, className)}><span aria-hidden="true" className={styles.indicator} /></span>;
  return <progress {...props} className={classNames(styles.progress, className)} value={value} max={max} />;
}

// Reserve one icon slot. The fallback remains visible until a slow read
// replaces it; unmounting never delays the real content.
export function DelayedSpinner({ fallback }: { fallback?: ReactNode }) {
  return <span className={styles.slot} aria-hidden="true">
    {fallback && <span className={styles.fallback}>{fallback}</span>}
    <span className={styles.delayed}><Spinner /></span>
  </span>;
}

export function RegionSpinner({ label }: { label: string }) {
  return <div role="status" aria-label={label} aria-busy="true" className={styles.waiting}>
    <DelayedSpinner />
  </div>;
}
