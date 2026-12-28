"use client";

import type { HTMLAttributes, ReactNode } from "react";
import { LoaderCircle } from "lucide-react";
import { classNames } from "../utils";
import styles from "./Progress.module.css";

/** Decorative indicator. The containing status or button provides the name. */
export function Spinner() {
  return <LoaderCircle aria-hidden="true" className={styles.spinner} />;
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

type ProgressAttributes = Omit<HTMLAttributes<HTMLElement>, "children" | "role" | "aria-label" | "aria-valuenow" | "aria-valuemin" | "aria-valuemax">;
type ProgressProps = ProgressAttributes & { "aria-label": string; value: number; max?: number };

/** Determinate values only, such as quota usage or completed work. */
export function Progress({ className, value, max = 100, "aria-label": label, ...props }: ProgressProps) {
  return <progress {...props} aria-label={label} className={classNames(styles.progress, className)} value={value} max={max} />;
}
