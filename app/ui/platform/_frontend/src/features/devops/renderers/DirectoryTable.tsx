"use client";

import { useRef, useState, type ComponentProps, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import {
  Button, ContentPage, EmptyState, Table, TablePagination, useCursorPagination,
  type CursorPageControls, type CursorPosition, type TablePaginationProps
} from "@ui/xiak";

/** Only for complete local collections. Cursor-backed directories must search at the source. */
export function useDirectorySearch(name: string, label: string, resetPage?: () => void, initial = "") {
  const collection = useTranslations("Collection");
  const labels = { clearSearch: collection("clearSearch"), collapseSearch: collection("collapseSearch") };
  const [value, setValue] = useState(initial);
  const focusRef = useRef<HTMLInputElement | HTMLButtonElement>(null);
  const term = value.trim().toLowerCase();
  const onChange = (text: string) => { setValue(text); resetPage?.(); };
  return {
    search: { name, label, labels, value, onChange, focusRef },
    matches: (...fields: string[]) => !term || fields.some(field => field.toLowerCase().includes(term)),
    empty: {
      title: collection("noMatchingItems"),
      action: <Button size="small" variant="secondary" onClick={() => {
        onChange(""); focusRef.current?.focus({ preventScroll: true });
      }}>{collection("resetQuery")}</Button>
    }
  };
}

type DirectoryPage<T> = { rows: readonly T[] } & (
  { page: number; controls: CursorPageControls } |
  { summary: string; controls: Omit<Extract<TablePaginationProps, { pages: number }>, "labels"> }
);

// A server cursor can contain several display pages. Leave the cursor and
// authorization lifecycle with the reader and keep only offsets for local turns.
export function useDirectoryPagination({ cursors, browse, next, initial, onChange }: {
  cursors: string[]; browse(cursors: string[]): void; next?: string; initial?: CursorPosition; onChange?(): void;
}) {
  return useCursorPagination({
    index: cursors.length, initial, onChange, first: () => browse([]),
    previous: cursors.length ? () => browse(cursors.slice(0, -1)) : undefined,
    next: next ? () => browse([...cursors, next]) : undefined
  });
}

export function UtcTimestamp({ value, precision = "second" }: { value: string; precision?: "minute" | "second" }) {
  return <time dateTime={value} title={value}>
    <span>{value.slice(0, 10)}</span> <span>{value.slice(11, precision === "minute" ? 16 : 19)} UTC</span>
  </time>;
}

type FooterProps<T> = { page: DirectoryPage<T>; loading?: boolean; note?: ReactNode };

export function DirectoryFooter({ page, loading, note }: FooterProps<unknown>) {
  const t = useTranslations("Collection");
  const labels = {
    summary: "summary" in page
      ? (page.controls.pages > 1 ? t("page", { page: page.controls.page }) + " · " : "") + page.summary
      : t("page", { page: page.page }),
    pageSize: t("pageSize"), previous: t("previous"), next: t("next")
  };
  const controls = page.controls;
  const continuation = controls.mode === "cursor" && (controls.previous || controls.next);
  if (!loading && !page.rows.length && !continuation) return null;
  return <Table.Footer note={note}>
    <TablePagination {...controls} loading={loading} labels={labels}
      pageSizes={controls.mode === "cursor" ? [10, 20] : undefined} />
  </Table.Footer>;
}

export function DirectoryTable<T>({ columns, page, loading, error, empty, note, children, ...props }: FooterProps<T> & {
  columns: ReturnType<typeof Table.columns>;
  empty: Pick<ComponentProps<typeof EmptyState>, "title" | "description" | "icon" | "action">;
  error?: ReactNode;
  children(row: T): ReactNode;
} & Pick<ComponentProps<typeof Table>, "aria-label" | "className">) {
  return <ContentPage.Directory>
    {error || <Table {...props} data-directory variant="directory" mobileLayout="grid" compact={columns.compact} aria-busy={loading || undefined}
      empty={!loading && !page.rows.length && <EmptyState compact {...empty} />}>
      {columns.head}
      <tbody>{loading ? columns.loadingRows(5) : page.rows.map(children)}</tbody>
    </Table>}
    <DirectoryFooter page={page} loading={loading} note={note} />
  </ContentPage.Directory>;
}
