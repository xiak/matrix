"use client";

import { useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "../button/Button";
import { DelayedSpinner } from "../progress/Progress";
import { Select } from "../select/Select";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./Table.module.css";

type PaginationControls = {
  pageSize: number;
  pageSizes?: readonly number[];
  onPageSizeChange(size: number): void;
  labels: { summary: string; pageSize: string; previous: string; next: string };
  disabled?: boolean;
  loading?: boolean;
  pendingStep?: "previous" | "next" | "size";
  trailing?: ReactNode;
};

type PagePagination = {
  mode?: "pages";
  page: number;
  pages: number;
  onPageChange(page: number): void;
  onPageSizeFocus?(largestSize: number): void;
};

type CursorPagination = {
  mode: "cursor";
  previous?: () => void;
  next?: () => void;
};

export type TablePaginationProps = PaginationControls & (PagePagination | CursorPagination) | (CursorPagination &
  Omit<PaginationControls, "pageSize" | "onPageSizeChange" | "labels"> & {
    pageSize?: never; labels: Omit<PaginationControls["labels"], "pageSize">;
  });
export type CursorPageControls = CursorPagination & Pick<PaginationControls, "pageSize" | "onPageSizeChange">;

export const defaultTablePageSize = 10;
const defaultSizes = [defaultTablePageSize, 20, 50];
const sizeOptions = (sizes: readonly number[]) => sizes.map((size) => ({ value: String(size), label: String(size) }));
const defaultOptions = sizeOptions(defaultSizes);

// Fixed-size APIs supply authorized windows, sometimes empty or partially
// filled. Only the owner knows how to cross a window boundary. Keep local
// offsets, never rows or credentials, so going back can reauthorize reads.
export type CursorPosition = { pageSize: number; offsets: number[] };

export function useCursorPagination({ index, previous, next, first, onChange, initial }: {
  index: number;
  initial?: CursorPosition;
  previous?: () => void;
  next?: () => void;
  first(): void;
  onChange?(): void;
}) {
  const [pageSize, setPageSize] = useState(initial?.pageSize ?? defaultTablePageSize);
  const [offsets, setOffsets] = useState<number[]>(initial?.offsets ?? []);
  function reset() { setOffsets([]); }
  function resetWindow() { setOffsets((current) => current.slice(0, index)); }
  function onPageSizeChange(size: number) {
    if (size === pageSize) return;
    onChange?.();
    setPageSize(size);
    reset();
    if (index > 0) first();
  }
  function paginate<T>(items: readonly T[]) {
    const last = Math.max(0, Math.ceil(items.length / pageSize) - 1);
    const offset = Math.min(offsets[index] ?? 0, last);
    const start = offset * pageSize;
    const preceding = Array.from({ length: index }, (_, i) => offsets[i] ?? 0);
    const page = index + 1 + preceding.reduce((sum, part) => sum + part, 0) + offset;
    const move = (part: number, cross?: () => void) => () => {
      onChange?.();
      setOffsets([...preceding, part]);
      cross?.();
    };
    return {
      rows: items.slice(start, start + pageSize), page, offset, last,
      controls: {
        mode: "cursor" as const, pageSize, onPageSizeChange,
        previous: offset > 0 ? move(offset - 1) : index > 0 && previous ? move(0, previous) : undefined,
        next: offset < last ? move(offset + 1) : next ? move(offset, next) : undefined
      }
    };
  }
  return { pageSize, offsets, onPageSizeChange, reset, resetWindow, paginate };
}

export function TablePagination(props: TablePaginationProps) {
  const disabled = props.disabled || props.loading || !!props.pendingStep;
  const step = !props.loading && props.pendingStep;
  const { labels, pageSize, pageSizes = defaultSizes } = props;
  const previous = props.mode === "cursor" ? props.previous
    : props.page > 1 ? () => props.onPageChange(props.page - 1) : undefined;
  const next = props.mode === "cursor" ? props.next
    : props.page < props.pages ? () => props.onPageChange(props.page + 1) : undefined;
  return <div className={styles.pagination}>
    <span className={styles.pageSummary} role="status" aria-busy={props.loading || undefined}>{props.loading ? <Skeleton /> : labels.summary}</span>
    <div className={styles.paginationControls}>
      {props.pageSize !== undefined && <div className={styles.pageSize} data-wide={pageSizes.some((size) => size >= 100) || undefined}>
        <Select controlSize="small" aria-label={props.labels.pageSize} aria-busy={step === "size" || undefined} disabled={disabled} value={String(pageSize)}
          onFocus={props.mode === "cursor" || disabled || !props.onPageSizeFocus ? undefined : () => props.onPageSizeFocus?.(Math.max(...pageSizes))}
          onValueChange={(value) => props.onPageSizeChange(Number(value))} options={pageSizes === defaultSizes ? defaultOptions : sizeOptions(pageSizes)} />
      </div>}
      <Button className={styles.pageStep} variant="ghost" size="small" iconOnly disabled={disabled || !previous}
        aria-busy={step === "previous" || undefined} aria-label={labels.previous} onClick={previous}>
        {step === "previous" ? <DelayedSpinner fallback={<ChevronLeft />} /> : <ChevronLeft aria-hidden="true" />}
      </Button>
      <Button className={styles.pageStep} variant="ghost" size="small" iconOnly disabled={disabled || !next}
        aria-busy={step === "next" || undefined} aria-label={labels.next} onClick={next}>
        {step === "next" ? <DelayedSpinner fallback={<ChevronRight />} /> : <ChevronRight aria-hidden="true" />}
      </Button>
      {props.trailing}
    </div>
  </div>;
}
